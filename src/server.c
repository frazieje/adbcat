#include "server.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netdb.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/event.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "hashtable.h"
#include "log.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

/* A connection to the local adb server, opened on behalf of one remote client. */
typedef struct adb_connection_t {
    struct bufferevent *adb_bev;
    struct bufferevent *gateway_bev;
    uint32_t client_id;
} adb_connection_t;

/* State of the single connection to the gateway. */
typedef struct gateway_link_t {
    struct sockaddr *adb_server_addr;
    socklen_t adb_server_addr_len;
    unsigned char session_key[SESSION_KEY_SIZE];
    /* the frame currently being received from the gateway */
    int frame_in_progress;
    frame_header_t frame;
    uint64_t frame_bytes_relayed;
} gateway_link_t;

enum frame_read_result {
    /* a forward frame is ready to be relayed */
    frame_read_forward,
    /* a frame was handled completely, look for the next one */
    frame_read_handled,
    frame_read_need_more_data,
    /* the gateway connection has been closed */
    frame_read_closed
};

/* client id -> adb_connection_t */
static HashTable adb_connections = HT_INITIALIZER

static void gateway_readcb(struct bufferevent *bev, void *ctx);

static void gateway_eventcb(struct bufferevent *bev, short what, void *ctx);

static void adb_readcb(struct bufferevent *bev, void *ctx);

static void adb_eventcb(struct bufferevent *bev, short what, void *ctx);

/****************** CLOSING ******************/

static void close_adb_connection(adb_connection_t *cxn) {
    // FIXME(#13): the bufferevent is used after it is freed, and closes the socket itself
    bufferevent_free(cxn->adb_bev);
    evutil_closesocket(bufferevent_getfd(cxn->adb_bev));
    ht_erase(&adb_connections, &cxn->client_id);
}

/* Closes the gateway connection and everything that depends on it, and stops the event loop. */
static void close_gateway(struct bufferevent *bev) {
    log_verbose("closing gateway connection\n");
    struct event_base *base = bufferevent_get_base(bev);
    // FIXME(#13): as above
    bufferevent_free(bev);
    evutil_closesocket(bufferevent_getfd(bev));
    log_verbose("closing any local connections to the adb server\n");
    int count = 0;
    for (size_t chain = 0; chain < adb_connections.capacity; ++chain) {
        HTNode *next;
        for (HTNode *node = adb_connections.nodes[chain]; node; node = next) {
            next = node->next;
            count++;
            close_adb_connection(node->value);
        }
    }
    log_verbose("closed %d adb server connections\n", count);
    event_base_loopexit(base, NULL);
}

/****************** ADB SERVER -> GATEWAY ******************/

/* Installed while the gateway connection's full output buffer is holding up the adb connections. */
static void gateway_drained_writecb(struct bufferevent *bev, void *ctx) {
    log_verbose("gateway_drained_writecb\n");
    bufferevent_setcb(bev, gateway_readcb, NULL, gateway_eventcb, ctx);
    bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
    for (size_t chain = 0; chain < adb_connections.capacity; ++chain) {
        for (HTNode *node = adb_connections.nodes[chain]; node; node = node->next) {
            adb_connection_t *cxn = node->value;
            bufferevent_enable(cxn->adb_bev, EV_READ);
        }
    }
}

/* Stops reading from an adb connection until the gateway connection has written out part of its backlog. */
static void pause_adb_until_gateway_drained(adb_connection_t *cxn) {
    void *gateway_ctx;
    bufferevent_getcb(cxn->gateway_bev, NULL, NULL, NULL, &gateway_ctx);
    bufferevent_setcb(cxn->gateway_bev, gateway_readcb, gateway_drained_writecb, gateway_eventcb, gateway_ctx);
    bufferevent_setwatermark(cxn->gateway_bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, MAX_OUTPUT_BUFFER_SIZE);
    bufferevent_disable(cxn->adb_bev, EV_READ);
}

/* Wraps whatever the adb server sent in a forward frame for the client this connection belongs to. */
static void adb_readcb(struct bufferevent *bev, void *ctx) {
    adb_connection_t *cxn = ctx;
    struct evbuffer *src = bufferevent_get_input(bev);
    struct evbuffer *dst = bufferevent_get_output(cxn->gateway_bev);
    size_t len = evbuffer_get_length(src);

    log_verbose("adb_readcb reading %lu bytes from client adb cxn (from %d)\n", len, cxn->client_id);
    if (len == 0) {
        return;
    }

    const frame_header_t header = { .type = frame_forward, .client_id = cxn->client_id, .length = len };
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    protocol_write_frame_header(header_bytes, &header);
    if (evbuffer_add(dst, header_bytes, FRAME_HEADER_SIZE) == 0 && evbuffer_add_buffer(dst, src) == 0) {
        log_verbose("adb_readcb wrote %lu total bites with %d preamble and %lu payload bytes\n",
                    FRAME_HEADER_SIZE + len, FRAME_HEADER_SIZE, len);
    }
    if (evbuffer_get_length(dst) >= MAX_OUTPUT_BUFFER_SIZE) {
        pause_adb_until_gateway_drained(cxn);
    }
}

/* Tells the gateway that the adb server's end of a client's connection is gone. */
static void send_close_frame(const adb_connection_t *cxn) {
    const frame_header_t header = { .type = frame_close, .client_id = cxn->client_id, .length = 0 };
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    protocol_write_frame_header(header_bytes, &header);
    if (evbuffer_add(bufferevent_get_output(cxn->gateway_bev), header_bytes, FRAME_HEADER_SIZE) == 0) {
        log_verbose("wrote %d bytes to close client %d\n", FRAME_HEADER_SIZE, cxn->client_id);
    }
}

static void adb_eventcb(struct bufferevent *bev, short what, void *ctx) {
    (void) bev;
    if (!(what & (BEV_EVENT_EOF | BEV_EVENT_ERROR))) {
        return;
    }
    if (what & BEV_EVENT_ERROR) {
        if (errno)
            perror("connection error");
    }
    log_verbose("adb_eventcb eof or error\n");

    adb_connection_t *cxn = ctx;
    send_close_frame(cxn);
    close_adb_connection(cxn);
}

/****************** GATEWAY -> ADB SERVER ******************/

/* Installed while an adb connection's full output buffer is holding up the gateway connection. */
static void adb_drained_writecb(struct bufferevent *bev, void *ctx) {
    log_verbose("adb_drained_writecb\n");
    adb_connection_t *cxn = ctx;
    bufferevent_setcb(bev, adb_readcb, NULL, adb_eventcb, cxn);
    bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
    if (cxn->gateway_bev)
        bufferevent_enable(cxn->gateway_bev, EV_READ);
}

/* Stops reading from the gateway until an adb connection has written out part of its backlog. */
static void pause_gateway_until_adb_drained(adb_connection_t *cxn) {
    bufferevent_setcb(cxn->adb_bev, adb_readcb, adb_drained_writecb, adb_eventcb, cxn);
    bufferevent_setwatermark(cxn->adb_bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, MAX_OUTPUT_BUFFER_SIZE);
    bufferevent_disable(cxn->gateway_bev, EV_READ);
}

/*
 * Reads the gateway's answer to our hello, which carries the session key.
 *
 * @return 1 once the session is established, 0 if more data is needed, -1 if the gateway connection was closed
 */
static int read_session_response(struct bufferevent *bev, gateway_link_t *link) {
    struct evbuffer *src = bufferevent_get_input(bev);
    unsigned char response[SESSION_RESPONSE_SIZE];
    if (!session_key_is_empty(link->session_key)) {
        return 1;
    }
    if (evbuffer_get_length(src) < SESSION_RESPONSE_SIZE) {
        log_verbose("gateway_readcb short read from gateway, aborting for now\n");
        return 0;
    }
    evbuffer_remove(src, response, SESSION_RESPONSE_SIZE);
    if (memcmp(response, SESSION_OK_RESPONSE, SESSION_OK_RESPONSE_SIZE) != 0) {
        log_verbose("gateway_readcb handshake failed 0x143\n");
        close_gateway(bev);
        return -1;
    }
    memcpy(link->session_key, &response[SESSION_OK_RESPONSE_SIZE], SESSION_KEY_SIZE);
    char session_key_str[SESSION_KEY_STRING_SIZE];
    session_key_to_str(session_key_str, link->session_key);
    printf("local adb server shared via adbcat at %s\n", session_key_str);
    return 1;
}

static void handle_close_frame(struct evbuffer *src) {
    log_verbose("message is a close message\n");
    uint32_t client_id;
    // FIXME(#12): the frame's length field is left in the buffer
    evbuffer_remove(src, &client_id, FRAME_CLIENT_ID_SIZE);
    adb_connection_t *cxn = ht_lookup(&adb_connections, &client_id);
    log_verbose("process close message for client %d\n", client_id);
    if (cxn != NULL) {
        log_verbose("client %d has active connection with adb server, closing\n", client_id);
        close_adb_connection(cxn);
    } else {
        log_verbose("no active connection found for client %d\n", client_id);
    }
}

/* Reads the header of the next frame from the gateway. Close frames are handled here. */
static enum frame_read_result read_frame_header(struct bufferevent *bev, gateway_link_t *link) {
    struct evbuffer *src = bufferevent_get_input(bev);
    log_verbose("read new message\n");
    // FIXME(#12): this is shorter than a frame header
    const size_t min_frame_size = FRAME_TYPE_SIZE + FRAME_CLIENT_ID_SIZE + FRAME_CLIENT_ID_SIZE;
    if (evbuffer_get_length(src) < min_frame_size) {
        log_verbose("not enough bytes in buffer to read message, aborting for \n");
        return frame_read_need_more_data;
    }
    char type_bytes[FRAME_TYPE_SIZE];
    enum frame_type type;
    evbuffer_remove(src, type_bytes, FRAME_TYPE_SIZE);
    if (!protocol_parse_frame_type(type_bytes, &type)) {
        log_verbose("message is unrecognized, error\n");
        close_gateway(bev);
        return frame_read_closed;
    }
    if (type == frame_close) {
        handle_close_frame(src);
        return frame_read_handled;
    }

    memset(&link->frame, 0, sizeof(link->frame));
    link->frame.type = frame_forward;
    evbuffer_remove(src, &link->frame.client_id, FRAME_CLIENT_ID_SIZE);
    evbuffer_remove(src, &link->frame.length, FRAME_LENGTH_SIZE);
    log_verbose("message is a fward message from %d, with length %lu\n",
                link->frame.client_id, link->frame.length);
    link->frame_in_progress = 1;
    link->frame_bytes_relayed = 0;
    return frame_read_forward;
}

/* Opens the connection to the adb server that will carry the given client's traffic. */
static adb_connection_t *open_adb_connection(struct bufferevent *gateway_bev, gateway_link_t *link, uint32_t client_id) {
    log_verbose("no connection open for %d, opening\n", client_id);
    struct event_base *base = bufferevent_get_base(gateway_bev);
    struct bufferevent *adb_bev = bufferevent_socket_new(base, -1, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    if (bufferevent_socket_connect(adb_bev, link->adb_server_addr, (int) link->adb_server_addr_len) < 0) {
        log_verbose("bufferevent_socket_connect");
        bufferevent_free(adb_bev);
        return NULL;
    }
    adb_connection_t new_cxn = { .adb_bev = adb_bev, .gateway_bev = gateway_bev, .client_id = client_id };
    int insert_result = ht_insert(&adb_connections, &client_id, &new_cxn);
    /* the table stores a copy, which is the one that has to be used from here on */
    adb_connection_t *cxn = ht_lookup(&adb_connections, &client_id);
    log_verbose("newCxnP has from %d, insert = %d\n", cxn->client_id, insert_result);
    bufferevent_setcb(adb_bev, adb_readcb, NULL, adb_eventcb, cxn);
    bufferevent_enable(adb_bev, EV_READ | EV_WRITE);
    return cxn;
}

/*
 * Moves as much of the current forward frame as is buffered to the adb connection of the client it is from.
 *
 * @return 0 if the frame cannot be relayed at the moment, 1 otherwise
 */
static int relay_frame_to_adb(struct bufferevent *bev, gateway_link_t *link) {
    struct evbuffer *src = bufferevent_get_input(bev);
    const uint32_t client_id = link->frame.client_id;
    uint64_t remaining = link->frame.length - link->frame_bytes_relayed;
    log_verbose("message from client %d with %lu remaining...\n", client_id, remaining);

    adb_connection_t *cxn = ht_lookup(&adb_connections, &link->frame.client_id);
    if (cxn == NULL) {
        cxn = open_adb_connection(bev, link, client_id);
        if (cxn == NULL) {
            return 0;
        }
    }

    struct evbuffer *dst = bufferevent_get_output(cxn->adb_bev);
    // FIXME(#7): the length comes from the peer and sizes a stack array
    char data[remaining];
    int nbytes = evbuffer_remove(src, data, remaining);
    evbuffer_add(dst, data, nbytes);
    link->frame_bytes_relayed += nbytes;
    log_verbose("wrote %d bytes to client %d\n", nbytes, client_id);

    if (evbuffer_get_length(dst) >= MAX_OUTPUT_BUFFER_SIZE) {
        pause_gateway_until_adb_drained(cxn);
    }
    if (link->frame.length == link->frame_bytes_relayed) {
        log_verbose("message finished from %d\n", client_id);
        link->frame_in_progress = 0;
        link->frame_bytes_relayed = 0;
    }
    return 1;
}

static void gateway_readcb(struct bufferevent *bev, void *ctx) {
    gateway_link_t *link = ctx;
    struct evbuffer *src = bufferevent_get_input(bev);
    size_t len = evbuffer_get_length(src);

    if (read_session_response(bev, link) != 1) {
        return;
    }

    log_verbose("read %lu from gateway...\n", len);
    while ((len = evbuffer_get_length(src)) > 0) {
        log_verbose("%lu left in buffer...\n", len);
        if (!link->frame_in_progress) {
            switch (read_frame_header(bev, link)) {
                case frame_read_forward:
                case frame_read_handled:
                    continue;
                case frame_read_need_more_data:
                case frame_read_closed:
                    return;
            }
        }
        if (!relay_frame_to_adb(bev, link)) {
            return;
        }
    }
    log_verbose("processed all bytes in buffer\n");
}

static void gateway_eventcb(struct bufferevent *bev, short what, void *ctx) {
    if (what & BEV_EVENT_CONNECTED) {
        unsigned char hello[SERVER_HELLO_SIZE];
        protocol_write_server_hello(hello);
        evbuffer_prepend(bufferevent_get_output(bev), hello, SERVER_HELLO_SIZE);
    }
    if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
        if (what & BEV_EVENT_ERROR) {
            tls_log_error(bev, "gateway");
            if (errno)
                perror("gateway connection error");
        }
        /* Flush all pending data */
        gateway_readcb(bev, ctx);
        // FIXME(#15): gateway_readcb may already have closed the connection
        close_gateway(bev);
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

    sprintf(port_str, "%d", port);
    int ret = getaddrinfo("localhost", port_str, &hints, &candidates);
    if (ret != 0) {
        fprintf(stderr, "Error in getaddrinfo: %s\n", gai_strerror(ret));
        return NULL;
    }

    struct addrinfo *adb_server = find_reachable_address(candidates);
    if (adb_server == NULL) {
        fprintf(stderr, "Could not connect to adb server at localhost:%s\n", port_str);
    }
    return adb_server;
}

static struct bufferevent *connect_to_gateway(struct event_base *base, SSL_CTX *ssl_ctx, const server_config_t *config) {
    struct bufferevent *gateway_bev = tls_bufferevent_new(
        base, -1, ssl_ctx, BUFFEREVENT_SSL_CONNECTING, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    if (gateway_bev == NULL) {
        return NULL;
    }
    if (bufferevent_socket_connect(gateway_bev, config->gateway_addr, (int) config->gateway_addr_len) < 0) {
        perror("bufferevent_socket_connect");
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
        if (!ssl_ctx)
            return 1;
    }

    struct event_base *base = event_base_new();
    if (!base) {
        fprintf(stderr, "Couldn't open event base\n");
        return 1;
    }

    ht_setup(&adb_connections, sizeof(uint32_t), sizeof(adb_connection_t), 0);

    struct addrinfo *adb_server = find_adb_server(config->adb_server_port);
    if (adb_server == NULL) {
        return 1;
    }

    struct bufferevent *gateway_bev = connect_to_gateway(base, ssl_ctx, config);
    if (gateway_bev == NULL) {
        if (ssl_ctx != NULL)
            SSL_CTX_free(ssl_ctx);
        return 1;
    }

    gateway_link_t link;
    memset(&link, 0, sizeof(gateway_link_t));
    link.adb_server_addr = adb_server->ai_addr;
    link.adb_server_addr_len = adb_server->ai_addrlen;

    bufferevent_setcb(gateway_bev, gateway_readcb, NULL, gateway_eventcb, &link);
    bufferevent_enable(gateway_bev, EV_READ | EV_WRITE);

    return event_base_dispatch(base);
}
