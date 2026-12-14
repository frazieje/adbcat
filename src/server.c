#include "server.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/util.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "hashtable.h"
#include "log.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

/* How long an adb connection whose client is gone may stall while accepting the data still queued for it. */
#define ADB_FLUSH_TIMEOUT_SECONDS 10
/* How many clients may have an adb connection open at once. */
#define MAX_OPEN_ADB_CONNECTIONS 256
/*
 * Closed connections stay in the table until the gateway confirms them. A gateway that keeps opening clients
 * without ever confirming is not one to stay connected to.
 */
#define MAX_TRACKED_ADB_CONNECTIONS (4 * MAX_OPEN_ADB_CONNECTIONS)

/*
 * The adb server's end of one remote client's connection.
 *
 * It is created by the first frame that carries its client id and stays in `adb_connections` until the
 * gateway says the client is gone (a CLOSE frame). If the adb server hangs up first, the entry is kept with
 * `adb_bev` set to NULL so that frames the gateway had already sent for it are recognised and dropped instead
 * of being mistaken for a new client.
 */
typedef struct adb_connection_t {
    uint32_t client_id;
    struct bufferevent *adb_bev;
    /* set while reading from the gateway is paused because this connection's output is backed up */
    int gateway_paused;
} adb_connection_t;

static struct {
    struct event_base *base;
    struct bufferevent *gateway_bev;
    struct sockaddr *adb_server_addr;
    socklen_t adb_server_addr_len;
    int session_established;
    /* the forward frame whose payload is currently being received from the gateway */
    int frame_in_progress;
    uint32_t frame_client_id;
    uint64_t frame_bytes_remaining;
    size_t open_adb_connections;
    /* how many adb connections have reading from the gateway paused */
    size_t gateway_pause_count;
    /* set while adb connections are paused because the gateway connection's output is backed up */
    int adb_connections_paused;
    int stopping;
    int exit_code;
} server;

/* client id -> adb_connection_t * */
static HashTable adb_connections = HT_INITIALIZER

static void adb_readcb(struct bufferevent *bev, void *ctx);

static void adb_writecb(struct bufferevent *bev, void *ctx);

static void adb_eventcb(struct bufferevent *bev, short what, void *ctx);

static adb_connection_t *find_adb_connection(uint32_t client_id) {
    adb_connection_t **entry = ht_lookup(&adb_connections, &client_id);
    return entry != NULL ? *entry : NULL;
}

/****************** STOPPING ******************/

/* Closes everything and makes start_server() return `exit_code`. */
static void stop_server(int exit_code) {
    if (server.stopping) {
        return;
    }
    server.stopping = 1;
    server.exit_code = exit_code;

    tls_bufferevent_free(server.gateway_bev);
    server.gateway_bev = NULL;

    int count = 0;
    for (size_t chain = 0; chain < adb_connections.capacity; ++chain) {
        for (HTNode *node = adb_connections.nodes[chain]; node; node = node->next) {
            adb_connection_t *cxn = *(adb_connection_t **) node->value;
            if (cxn->adb_bev != NULL) {
                bufferevent_free(cxn->adb_bev);
                cxn->adb_bev = NULL;
                count++;
            }
        }
    }
    log_verbose("closed %d adb server connections\n", count);
    event_base_loopexit(server.base, NULL);
}

/****************** FLOW CONTROL ******************/

/* Stops reading from the gateway until `cxn` has written out part of its backlog. */
static void pause_gateway_for(adb_connection_t *cxn) {
    if (cxn->gateway_paused) {
        return;
    }
    cxn->gateway_paused = 1;
    bufferevent_setwatermark(cxn->adb_bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, 0);
    if (server.gateway_pause_count++ == 0) {
        bufferevent_disable(server.gateway_bev, EV_READ);
    }
}

static void resume_gateway_for(adb_connection_t *cxn) {
    if (!cxn->gateway_paused) {
        return;
    }
    cxn->gateway_paused = 0;
    bufferevent_setwatermark(cxn->adb_bev, EV_WRITE, 0, 0);
    if (--server.gateway_pause_count == 0 && !server.stopping) {
        bufferevent_enable(server.gateway_bev, EV_READ);
        /* frames that arrived before the pause are still waiting; run gateway_readcb from the event loop */
        bufferevent_trigger(server.gateway_bev, EV_READ, BEV_TRIG_IGNORE_WATERMARKS | BEV_TRIG_DEFER_CALLBACKS);
    }
}

static void set_adb_reading(int enabled) {
    for (size_t chain = 0; chain < adb_connections.capacity; ++chain) {
        for (HTNode *node = adb_connections.nodes[chain]; node; node = node->next) {
            const adb_connection_t *cxn = *(adb_connection_t **) node->value;
            if (cxn->adb_bev == NULL) {
                continue;
            }
            if (enabled) {
                bufferevent_enable(cxn->adb_bev, EV_READ);
                bufferevent_trigger(cxn->adb_bev, EV_READ, BEV_TRIG_IGNORE_WATERMARKS | BEV_TRIG_DEFER_CALLBACKS);
            } else {
                bufferevent_disable(cxn->adb_bev, EV_READ);
            }
        }
    }
}

/* Stops reading from the adb server while the gateway connection has too much queued. */
static int pause_adb_if_gateway_backed_up(void) {
    if (server.adb_connections_paused) {
        return 1;
    }
    if (evbuffer_get_length(bufferevent_get_output(server.gateway_bev)) < MAX_OUTPUT_BUFFER_SIZE) {
        return 0;
    }
    log_verbose("gateway connection is backed up, pausing adb connections\n");
    server.adb_connections_paused = 1;
    bufferevent_setwatermark(server.gateway_bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, 0);
    set_adb_reading(0);
    return 1;
}

static void gateway_writecb(struct bufferevent *bev, void *ctx) {
    (void) ctx;
    if (!server.adb_connections_paused
        || evbuffer_get_length(bufferevent_get_output(bev)) > MAX_OUTPUT_BUFFER_SIZE / 2) {
        return;
    }
    log_verbose("gateway connection is no longer backed up\n");
    server.adb_connections_paused = 0;
    bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
    set_adb_reading(1);
}

/****************** ADB SERVER -> GATEWAY ******************/

static void send_frame_header(enum frame_type type, uint32_t client_id, uint64_t length) {
    const frame_header_t header = { .type = type, .client_id = client_id, .length = length };
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    protocol_write_frame_header(header_bytes, &header);
    evbuffer_add(bufferevent_get_output(server.gateway_bev), header_bytes, FRAME_HEADER_SIZE);
}

/* Wraps whatever the adb server sent in a forward frame for the client this connection belongs to. */
static void adb_readcb(struct bufferevent *bev, void *ctx) {
    const adb_connection_t *cxn = ctx;
    struct evbuffer *src = bufferevent_get_input(bev);
    const size_t length = evbuffer_get_length(src);
    if (length == 0 || pause_adb_if_gateway_backed_up()) {
        /* what was read stays in the input buffer, which the read watermark caps */
        return;
    }

    send_frame_header(frame_forward, cxn->client_id, length);
    if (evbuffer_add_buffer(bufferevent_get_output(server.gateway_bev), src) != 0) {
        /* the header is already queued, so the stream to the gateway is beyond repair */
        fprintf(stderr, "Out of memory while relaying to the gateway\n");
        stop_server(1);
        return;
    }
    log_verbose("relayed %zu bytes from adb server to client %" PRIu32 "\n", length, cxn->client_id);
}

static void adb_writecb(struct bufferevent *bev, void *ctx) {
    if (evbuffer_get_length(bufferevent_get_output(bev)) <= MAX_OUTPUT_BUFFER_SIZE / 2) {
        resume_gateway_for(ctx);
    }
}

/*
 * The adb server's end of a connection is gone. Tell the gateway, and keep the entry around until the gateway
 * confirms that the client is closed.
 */
static void close_adb_side(adb_connection_t *cxn) {
    resume_gateway_for(cxn);
    bufferevent_free(cxn->adb_bev);
    cxn->adb_bev = NULL;
    server.open_adb_connections--;
    send_frame_header(frame_close, cxn->client_id, 0);
}

static void adb_eventcb(struct bufferevent *bev, short what, void *ctx) {
    adb_connection_t *cxn = ctx;
    if (!(what & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT))) {
        return;
    }
    if (what & BEV_EVENT_ERROR) {
        char reason[256];
        tls_describe_error(bev, reason, sizeof(reason));
        log_verbose("adb server connection error for client %" PRIu32 ": %s\n", cxn->client_id, reason);
    } else if (what & BEV_EVENT_TIMEOUT) {
        log_verbose("adb server stopped reading from client %" PRIu32 ", dropping it\n", cxn->client_id);
    } else {
        log_verbose("adb server closed the connection of client %" PRIu32 "\n", cxn->client_id);
    }
    close_adb_side(cxn);
}

/****************** GATEWAY -> ADB SERVER ******************/

static void free_detached(adb_connection_t *cxn) {
    bufferevent_free(cxn->adb_bev);
    free(cxn);
}

static void detached_writecb(struct bufferevent *bev, void *ctx) {
    if (evbuffer_get_length(bufferevent_get_output(bev)) == 0) {
        free_detached(ctx);
    }
}

static void detached_eventcb(struct bufferevent *bev, short what, void *ctx) {
    (void) bev;
    if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT)) {
        free_detached(ctx);
    }
}

/* The gateway reports that a client is gone: close its adb connection once it has received everything. */
static void handle_client_closed(uint32_t client_id) {
    adb_connection_t *cxn = find_adb_connection(client_id);
    if (cxn == NULL) {
        return;
    }
    log_verbose("client %" PRIu32 " is gone\n", client_id);
    ht_erase(&adb_connections, &client_id);
    if (cxn->adb_bev == NULL) {
        free(cxn);
        return;
    }

    resume_gateway_for(cxn);
    server.open_adb_connections--;
    if (evbuffer_get_length(bufferevent_get_output(cxn->adb_bev)) == 0) {
        free_detached(cxn);
        return;
    }
    /* no longer in the table: from here on it only exists to deliver what is already queued */
    const struct timeval flush_timeout = { ADB_FLUSH_TIMEOUT_SECONDS, 0 };
    bufferevent_disable(cxn->adb_bev, EV_READ);
    bufferevent_setcb(cxn->adb_bev, NULL, detached_writecb, detached_eventcb, cxn);
    bufferevent_set_timeouts(cxn->adb_bev, NULL, &flush_timeout);
}

/*
 * Opens the connection to the adb server that will carry the given client's traffic. If that fails the client
 * is closed, and the returned entry only serves to drop the rest of what it sends.
 *
 * @return NULL if out of memory
 */
static adb_connection_t *open_adb_connection(uint32_t client_id) {
    adb_connection_t *cxn = calloc(1, sizeof(adb_connection_t));
    if (cxn == NULL) {
        return NULL;
    }
    cxn->client_id = client_id;
    if (ht_insert(&adb_connections, &client_id, &cxn) == HT_ERROR) {
        free(cxn);
        return NULL;
    }

    if (server.open_adb_connections >= MAX_OPEN_ADB_CONNECTIONS) {
        fprintf(stderr, "Too many clients, turning away client %" PRIu32 "\n", client_id);
        send_frame_header(frame_close, client_id, 0);
        return cxn;
    }

    log_verbose("opening adb server connection for client %" PRIu32 "\n", client_id);
    cxn->adb_bev = bufferevent_socket_new(server.base, -1, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    if (cxn->adb_bev != NULL
        && bufferevent_socket_connect(cxn->adb_bev, server.adb_server_addr, (int) server.adb_server_addr_len) < 0) {
        bufferevent_free(cxn->adb_bev);
        cxn->adb_bev = NULL;
    }
    if (cxn->adb_bev == NULL) {
        fprintf(stderr, "Could not connect to the adb server for client %" PRIu32 "\n", client_id);
        send_frame_header(frame_close, client_id, 0);
        return cxn;
    }

    const struct timeval stall_timeout = { WRITE_STALL_TIMEOUT_SECONDS, 0 };
    server.open_adb_connections++;
    bufferevent_setcb(cxn->adb_bev, adb_readcb, adb_writecb, adb_eventcb, cxn);
    bufferevent_setwatermark(cxn->adb_bev, EV_READ, 0, MAX_INPUT_BUFFER_SIZE);
    bufferevent_set_timeouts(cxn->adb_bev, NULL, &stall_timeout);
    bufferevent_enable(cxn->adb_bev, EV_WRITE);
    if (!server.adb_connections_paused) {
        bufferevent_enable(cxn->adb_bev, EV_READ);
    }
    return cxn;
}

/*
 * Reads the gateway's answer to our hello, which carries the session key.
 *
 * @return 1 once the session is established, 0 if more data is needed or the server is stopping
 */
static int read_session_response(struct evbuffer *src) {
    unsigned char response[SESSION_RESPONSE_SIZE];
    if (server.session_established) {
        return 1;
    }
    if (evbuffer_get_length(src) < SESSION_RESPONSE_SIZE) {
        return 0;
    }
    evbuffer_remove(src, response, SESSION_RESPONSE_SIZE);
    if (memcmp(response, SESSION_OK_RESPONSE, SESSION_OK_RESPONSE_SIZE) != 0) {
        fprintf(stderr, "Unexpected response from the gateway, is it an adbcat gateway?\n");
        stop_server(1);
        return 0;
    }
    char session_key_str[SESSION_KEY_STRING_SIZE];
    session_key_to_str(session_key_str, &response[SESSION_OK_RESPONSE_SIZE]);
    printf("local adb server shared via adbcat at %s\n", session_key_str);
    server.session_established = 1;
    return 1;
}

/*
 * Reads the next frame header from the gateway. Close frames are acted on straight away.
 *
 * @return 1 if a header was consumed, 0 if more data is needed or the server is stopping
 */
static int read_frame_header(struct evbuffer *src) {
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    frame_header_t header;
    if (evbuffer_get_length(src) < FRAME_HEADER_SIZE) {
        return 0;
    }
    evbuffer_remove(src, header_bytes, FRAME_HEADER_SIZE);
    if (!protocol_parse_frame_header(header_bytes, &header)) {
        fprintf(stderr, "The gateway sent a malformed frame\n");
        stop_server(1);
        return 0;
    }
    if (header.type == frame_close) {
        handle_client_closed(header.client_id);
        return 1;
    }

    server.frame_in_progress = header.length > 0;
    server.frame_client_id = header.client_id;
    server.frame_bytes_remaining = header.length;
    return 1;
}

/*
 * Moves as much of the current forward frame as is buffered to the adb connection of the client it is from.
 *
 * @return 1 if the payload buffered so far was consumed, 0 if reading has to stop for now
 */
static int relay_frame_payload(struct evbuffer *src) {
    const size_t available = evbuffer_get_length(src);
    /* the frame length is whatever the gateway claims: never use it for more than counting */
    const size_t chunk = server.frame_bytes_remaining < available
                         ? (size_t) server.frame_bytes_remaining : available;
    const uint32_t client_id = server.frame_client_id;

    adb_connection_t *cxn = find_adb_connection(client_id);
    if (cxn == NULL) {
        if (adb_connections.size >= MAX_TRACKED_ADB_CONNECTIONS) {
            fprintf(stderr, "The gateway is not confirming closed clients\n");
            stop_server(1);
            return 0;
        }
        cxn = open_adb_connection(client_id);
        if (cxn == NULL) {
            fprintf(stderr, "Out of memory\n");
            stop_server(1);
            return 0;
        }
    }

    if (cxn->adb_bev == NULL) {
        /* the adb server already hung up on this client */
        evbuffer_drain(src, chunk);
    } else {
        struct evbuffer *dst = bufferevent_get_output(cxn->adb_bev);
        if (evbuffer_get_length(dst) >= MAX_OUTPUT_BUFFER_SIZE) {
            /* the rest stays in the gateway connection's input buffer until this connection catches up */
            pause_gateway_for(cxn);
            return 0;
        }
        if (evbuffer_remove_buffer(src, dst, chunk) != (int) chunk) {
            fprintf(stderr, "Out of memory while relaying to the adb server\n");
            stop_server(1);
            return 0;
        }
        log_verbose("relayed %zu bytes from client %" PRIu32 " to adb server\n", chunk, client_id);
    }

    server.frame_bytes_remaining -= chunk;
    server.frame_in_progress = server.frame_bytes_remaining > 0;
    return 1;
}

static void gateway_readcb(struct bufferevent *bev, void *ctx) {
    (void) ctx;
    struct evbuffer *src = bufferevent_get_input(bev);

    if (!read_session_response(src)) {
        return;
    }
    while (evbuffer_get_length(src) > 0) {
        const int progressed = server.frame_in_progress ? relay_frame_payload(src) : read_frame_header(src);
        if (!progressed) {
            return;
        }
    }
}

static void gateway_eventcb(struct bufferevent *bev, short what, void *ctx) {
    (void) ctx;
    if (what & BEV_EVENT_CONNECTED) {
        log_verbose("connected to the gateway\n");
    }
    if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
        char reason[256] = "the gateway closed the connection";
        if (what & BEV_EVENT_ERROR) {
            tls_describe_error(bev, reason, sizeof(reason));
        }
        fprintf(stderr, "%s: %s\n",
                server.session_established ? "Lost the connection to the gateway"
                                           : "Could not set up a session with the gateway",
                reason);
        stop_server(1);
    }
}

/****************** STARTUP ******************/

/* Finds the address of the local adb server, making sure it accepts connections. */
static struct addrinfo *find_adb_server(int port) {
    struct addrinfo hints;
    struct addrinfo *candidates;
    char port_str[32];

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    snprintf(port_str, sizeof(port_str), "%d", port);
    int ret = getaddrinfo("localhost", port_str, &hints, &candidates);
    if (ret != 0) {
        fprintf(stderr, "Error in getaddrinfo: %s\n", evutil_gai_strerror(ret));
        return NULL;
    }

    struct addrinfo *adb_server = find_reachable_address(candidates);
    if (adb_server == NULL) {
        fprintf(stderr, "Could not connect to adb server at localhost:%s\n", port_str);
    }
    return adb_server;
}

static struct bufferevent *connect_to_gateway(SSL_CTX *ssl_ctx, const server_config_t *config) {
    struct bufferevent *gateway_bev = tls_bufferevent_connect(server.base, ssl_ctx, config->gateway_host);
    if (gateway_bev == NULL) {
        return NULL;
    }
    /* queued now so that it is the first thing written once the connection is up */
    unsigned char hello[SERVER_HELLO_SIZE];
    protocol_write_server_hello(hello);
    if (evbuffer_add(bufferevent_get_output(gateway_bev), hello, SERVER_HELLO_SIZE) != 0) {
        bufferevent_free(gateway_bev);
        return NULL;
    }
    bufferevent_setcb(gateway_bev, gateway_readcb, gateway_writecb, gateway_eventcb, NULL);
    bufferevent_setwatermark(gateway_bev, EV_READ, 0, MAX_INPUT_BUFFER_SIZE);
    bufferevent_enable(gateway_bev, EV_READ | EV_WRITE);
    if (bufferevent_socket_connect(gateway_bev, config->gateway_addr, (int) config->gateway_addr_len) < 0) {
        fprintf(stderr, "Could not connect to the gateway\n");
        bufferevent_free(gateway_bev);
        return NULL;
    }
    return gateway_bev;
}

int start_server(const server_config_t *config) {
    printf("Running in server mode\n");
    SSL_CTX *ssl_ctx = NULL;

    if (!config->enable_cleartext) {
        ssl_ctx = tls_create_connect_context();
        if (!ssl_ctx) {
            fprintf(stderr, "Could not create TLS context\n");
            return 1;
        }
    }

    server.base = event_base_new();
    if (!server.base) {
        fprintf(stderr, "Couldn't open event base\n");
        return 1;
    }

    if (ht_setup(&adb_connections, sizeof(uint32_t), sizeof(adb_connection_t *), 0) != HT_SUCCESS) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }

    const struct addrinfo *adb_server = find_adb_server(config->adb_server_port);
    if (adb_server == NULL) {
        return 1;
    }
    server.adb_server_addr = adb_server->ai_addr;
    server.adb_server_addr_len = adb_server->ai_addrlen;

    server.gateway_bev = connect_to_gateway(ssl_ctx, config);
    if (server.gateway_bev == NULL) {
        return 1;
    }

    event_base_dispatch(server.base);
    return server.exit_code;
}
