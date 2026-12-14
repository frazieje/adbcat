#include "gateway.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/in.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "gateway_sessions.h"
#include "log.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

#define CLOSING_TIMEOUT_SECONDS 10
#define LISTEN_BACKLOG 8192

enum relay_result {
    relay_ok,
    /* not enough input buffered yet to make progress */
    relay_need_more_data,
    /* the connection misbehaved and has to be closed */
    relay_error,
    /* a server asked for the peer (one of its clients) to be closed */
    relay_close_peer
};

/* NULL when the gateway runs in cleartext mode. */
static SSL_CTX *accept_ssl_ctx;

static void readcb(struct bufferevent *bev, void *ctx);

static void writecb(struct bufferevent *bev, void *ctx);

static void drained_writecb(struct bufferevent *bev, void *ctx);

static void eventcb(struct bufferevent *bev, short events, void *ctx);

/****************** HANDSHAKE ******************/

static int has_role(const gateway_connection_t *conn) {
    return conn->role == role_server || conn->role == role_client;
}

static int has_session(const gateway_connection_t *conn) {
    return !session_key_is_empty(conn->session_key);
}

static enum relay_result read_hello(gateway_connection_t *conn) {
    unsigned char hello[HANDSHAKE_HELLO_SIZE];
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    const size_t input_length = evbuffer_get_length(input);
    if (input_length < HANDSHAKE_HELLO_SIZE) {
        log_verbose("short read from new client %s, aborting for now\n", conn->addr_str);
        return relay_need_more_data;
    }
    int nbytes = evbuffer_remove(input, hello, HANDSHAKE_HELLO_SIZE);
    log_verbose("removed %d from buffer of length %lu\n", nbytes, input_length);
    if (!protocol_hello_has_magic(hello)) {
        fprintf(stderr, "new client %s handshake failed 0x143\n", conn->addr_str);
        return relay_error;
    }
    switch (protocol_parse_hello_role(hello)) {
        case role_client:
            log_verbose("%s indicated a client session type\n", conn->addr_str);
            conn->role = role_client;
            return relay_ok;
        case role_server:
            log_verbose("%s indicated a server session type\n", conn->addr_str);
            conn->role = role_server;
            return relay_ok;
        default:
            fprintf(stderr, "new client %s handshake failed 0x322\n", conn->addr_str);
            return relay_error;
    }
}

/* A client names the session it wants to join. */
static enum relay_result read_session_key(gateway_connection_t *conn) {
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    const size_t input_length = evbuffer_get_length(input);
    if (input_length < SESSION_KEY_SIZE) {
        log_verbose("short read from client session %s, aborting for now\n", conn->addr_str);
        return relay_need_more_data;
    }
    int nbytes = evbuffer_remove(input, conn->session_key, SESSION_KEY_SIZE);
    if (nbytes != SESSION_KEY_SIZE) {
        return relay_error;
    }
    log_verbose("removed %d from buffer of length %lu\n", nbytes, input_length);
    return has_session(conn) ? relay_ok : relay_error;
}

/* A server is given a fresh session by the gateway. */
static enum relay_result assign_session_key(gateway_connection_t *conn) {
    unsigned char session_key[SESSION_KEY_SIZE];
    unsigned char response[SESSION_RESPONSE_SIZE];
    generate_session_key(session_key);
    protocol_write_session_response(response, session_key);
    if (evbuffer_add(bufferevent_get_output(conn->bev), response, SESSION_RESPONSE_SIZE) != 0) {
        return relay_error;
    }
    memcpy(conn->session_key, session_key, SESSION_KEY_SIZE);
    return relay_ok;
}

/* Moves the handshake forward as far as the buffered input allows. */
static enum relay_result establish_session(gateway_connection_t *conn) {
    enum relay_result result;
    if (!has_role(conn)) {
        log_verbose("%s does not have a connection type\n", conn->addr_str);
        result = read_hello(conn);
        if (result != relay_ok) {
            return result;
        }
    }

    if (!has_session(conn)) {
        log_verbose("%s does not have an active session\n", conn->addr_str);
        result = conn->role == role_client ? read_session_key(conn) : assign_session_key(conn);
        if (result != relay_ok) {
            return result;
        }
    }

    // FIXME(#17): runs on every read, not only when the handshake completes
    if (gateway_sessions_add(conn)) {
        gateway_sessions_print();
    }

    char session_key_str[SESSION_KEY_STRING_SIZE];
    session_key_to_str(session_key_str, conn->session_key);
    log_verbose("%s has session key %s\n", conn->addr_str, session_key_str);
    return relay_ok;
}

/****************** RELAYING ******************/

static void finish_frame(gateway_connection_t *conn) {
    memset(&conn->relay, 0, sizeof(conn->relay));
}

/* Data from a server arrives in frames that say which client they are for. */
static enum relay_result begin_frame_from_server(gateway_connection_t *conn) {
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    if (conn->relay.in_progress) {
        return relay_ok;
    }
    log_verbose("read new server message from %s\n", conn->addr_str);
    if (evbuffer_get_length(input) < FRAME_HEADER_SIZE) {
        log_verbose("not enough data to read server message from %s, aborting for now\n", conn->addr_str);
        return relay_need_more_data;
    }
    char type[FRAME_TYPE_SIZE];
    frame_header_t header = {0};
    evbuffer_remove(input, type, FRAME_TYPE_SIZE);
    if (!protocol_parse_frame_type(type, &header.type)) {
        log_verbose("message is unrecognized, error\n");
        return relay_error;
    }
    evbuffer_remove(input, &header.client_id, FRAME_CLIENT_ID_SIZE);
    evbuffer_remove(input, &header.length, FRAME_LENGTH_SIZE);
    if (header.type == frame_close) {
        log_verbose("message from server %s is a close message for client %d with length %lu\n",
                    conn->addr_str, header.client_id, header.length);
    } else {
        log_verbose("message from server %s is a fward message for client %d, with length %lu\n",
                    conn->addr_str, header.client_id, header.length);
    }
    conn->relay.in_progress = 1;
    conn->relay.header = header;
    conn->relay.needs_header = 0;
    conn->relay.bytes_sent = 0;
    return relay_ok;
}

/* Data from a client is a raw byte stream; whatever is buffered becomes one frame for the server. */
static enum relay_result begin_frame_from_client(gateway_connection_t *conn) {
    if (conn->relay.in_progress) {
        return relay_ok;
    }
    conn->relay.in_progress = 1;
    conn->relay.header.type = frame_forward;
    conn->relay.header.client_id = gateway_client_id(conn);
    conn->relay.header.length = evbuffer_get_length(bufferevent_get_input(conn->bev));
    conn->relay.needs_header = 1;
    conn->relay.bytes_sent = 0;
    return relay_ok;
}

static enum relay_result begin_frame(gateway_connection_t *conn) {
    if (conn->role == role_server) {
        return begin_frame_from_server(conn);
    }
    if (conn->role == role_client) {
        return begin_frame_from_client(conn);
    }
    return relay_error;
}

/* The connection the current frame of `conn` has to be delivered to. */
static gateway_connection_t *find_peer(const gateway_connection_t *conn) {
    if (conn->role == role_server)
        return gateway_sessions_find_client(conn->session_key, conn->relay.header.client_id);
    if (conn->role == role_client)
        return gateway_sessions_find_server(conn->session_key);
    return NULL;
}

static enum relay_result handle_missing_peer(gateway_connection_t *conn) {
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    const size_t input_length = evbuffer_get_length(input);
    log_verbose("peer not found for client %s", conn->addr_str);
    if (input_length <= MAX_INPUT_BUFFER_SIZE) {
        // FIXME(#11): nothing is consumed, so the caller's loop never ends
        log_verbose(", aborting for now \n");
        return relay_ok;
    }
    evbuffer_drain(input, input_length);
    if (conn->role == role_client) {
        log_verbose(", drained and closing %s\n", conn->addr_str);
        return relay_error;
    }
    log_verbose(", drained %s\n", conn->addr_str);
    return relay_ok;
}

/* Stops reading from `source` until `destination` has written out part of its backlog. */
static void pause_until_drained(gateway_connection_t *source, gateway_connection_t *destination) {
    log_verbose("peer %s buffer full, disable %s until drained\n", destination->addr_str, source->addr_str);
    bufferevent_setcb(destination->bev, readcb, drained_writecb, eventcb, destination);
    bufferevent_setwatermark(destination->bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, MAX_OUTPUT_BUFFER_SIZE);
    bufferevent_disable(source->bev, EV_READ);
}

/* Moves as much of the current frame of `conn` as is buffered over to its peer. */
static enum relay_result relay_frame(gateway_connection_t *conn, gateway_connection_t **peer_out) {
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    gateway_relay_progress_t *relay = &conn->relay;
    if (!relay->in_progress)
        return relay_ok;

    gateway_connection_t *peer = find_peer(conn);
    *peer_out = peer;
    if (peer == NULL) {
        return handle_missing_peer(conn);
    }
    if (relay->header.type == frame_close) {
        finish_frame(conn);
        return relay_close_peer;
    }

    struct evbuffer *peer_output = bufferevent_get_output(peer->bev);
    if (relay->needs_header) {
        log_verbose("message from %s to %s requires preamble, adding\n", conn->addr_str, peer->addr_str);
        unsigned char header[FRAME_HEADER_SIZE];
        protocol_write_frame_header(header, &relay->header);
        evbuffer_add(peer_output, header, FRAME_HEADER_SIZE);
    }

    // FIXME(#7): the length comes from the peer and sizes a stack array
    uint64_t remaining = relay->header.length - relay->bytes_sent;
    char data[remaining];
    int nbytes = evbuffer_remove(input, data, remaining);
    evbuffer_add(peer_output, data, nbytes);
    relay->bytes_sent += nbytes;
    log_verbose("wrote %d bytes (%d total) of %d from fd %d\n",
                nbytes, relay->bytes_sent, relay->header.length, relay->header.client_id);

    if (evbuffer_get_length(peer_output) >= MAX_OUTPUT_BUFFER_SIZE) {
        pause_until_drained(conn, peer);
    }
    if (relay->header.length == relay->bytes_sent) {
        log_verbose("message finished from %d\n", relay->header.client_id);
        finish_frame(conn);
    }
    return relay_ok;
}

/* Relays everything buffered on `conn`. `peer_out` is set to the last connection data was relayed to. */
static enum relay_result relay_input(gateway_connection_t *conn, gateway_connection_t **peer_out) {
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    size_t input_length;
    enum relay_result result;
    while ((input_length = evbuffer_get_length(input)) > 0) {
        log_verbose("%lu left in buffer from %s...\n", input_length, conn->addr_str);
        result = begin_frame(conn);
        if (result != relay_ok) {
            return result;
        }
        result = relay_frame(conn, peer_out);
        if (result != relay_ok) {
            return result;
        }
    }
    log_verbose("no bytes left to handle for %s\n", conn->addr_str);
    return relay_ok;
}

/****************** CLOSING ******************/

/* Removes the connection from its session and releases it. Returns 1 if it was part of a session. */
static int destroy_connection(gateway_connection_t *conn) {
    log_verbose("closing client %s\n", conn->addr_str);
    int was_registered = gateway_sessions_remove(conn);
    // FIXME(#13): the bufferevent is used after it is freed, and closes the socket itself
    bufferevent_free(conn->bev);
    evutil_closesocket(bufferevent_getfd(conn->bev));
    free(conn);
    return was_registered;
}

/*
 * Stops relaying for the connection. It is destroyed once its pending output has been written (see
 * finish_closing_if_flushed), or after a timeout if the other end does not cooperate.
 */
static void start_closing(gateway_connection_t *conn, enum gateway_connection_state closing_state) {
    if (conn->state != connection_active)
        return;
    conn->state = closing_state;
    struct timeval timeout = { CLOSING_TIMEOUT_SECONDS, 0 };
    bufferevent_set_timeouts(conn->bev, &timeout, &timeout);
}

/*
 * Advances the TLS closing handshake.
 *
 * @return 1 when the shutdown is complete, 0 when it is waiting on the peer, -1 if it failed
 */
static int drive_tls_shutdown(gateway_connection_t *conn) {
    SSL *ssl = bufferevent_openssl_get_ssl(conn->bev);
    const int result = SSL_shutdown(ssl);
    if (result == 1) {
        return 1;
    }
    if (result == 0) {
        // close_notify sent, waiting for peer's close_notify
        // keep the connection alive and keep reading
        bufferevent_enable(conn->bev, EV_READ | EV_WRITE);
        return 0;
    }

    const int error = SSL_get_error(ssl, result);
    if (error == SSL_ERROR_WANT_READ) {
        log_verbose("closing client %s ssl error want read\n", conn->addr_str);
        bufferevent_enable(conn->bev, EV_READ);
        return 0;
    }
    if (error == SSL_ERROR_WANT_WRITE) {
        log_verbose("closing client %s ssl error want write\n", conn->addr_str);
        bufferevent_enable(conn->bev, EV_WRITE);
        return 0;
    }
    log_verbose("closing client %s ssl error %d\n", conn->addr_str, error);

    return -1;
}

/* Destroys a closing connection once everything queued for it has been written. `conn` may be NULL. */
static void finish_closing_if_flushed(gateway_connection_t *conn) {
    if (conn == NULL || conn->state == connection_active) {
        return;
    }
    if (evbuffer_get_length(bufferevent_get_output(conn->bev)) != 0) {
        return;
    }
    if (accept_ssl_ctx != NULL) {
        const int shutdown_result = drive_tls_shutdown(conn);
        log_verbose("tls shutdown for %s returned %d\n", conn->addr_str, shutdown_result);
        if (shutdown_result == 0) {
            return;
        }
    }
    destroy_connection(conn);
}

/* Tells the server of a session that one of its clients is gone, so it can drop its adb connection. */
static void notify_server_of_client_disconnect(const gateway_connection_t *client) {
    gateway_connection_t *server = gateway_sessions_find_server(client->session_key);
    if (server == NULL) {
        log_verbose("client %s disconnected, no server found. not sending close msg\n", client->addr_str);
        return;
    }
    log_verbose("found server %s for client %s, sending close message to server\n",
                server->addr_str, client->addr_str);
    const frame_header_t close_header = {
        .type = frame_close,
        .client_id = gateway_client_id(client),
        .length = 0
    };
    unsigned char frame[FRAME_HEADER_SIZE];
    protocol_write_frame_header(frame, &close_header);
    if (evbuffer_add(bufferevent_get_output(server->bev), frame, FRAME_HEADER_SIZE) == 0) {
        log_verbose("wrote %d bytes to server %s close client %s\n",
                    FRAME_HEADER_SIZE, server->addr_str, client->addr_str);
    }
}

/****************** BUFFEREVENT CALLBACKS ******************/

static void readcb(struct bufferevent *bev, void *ctx) {
    (void) bev;
    gateway_connection_t *conn = ctx;
    gateway_connection_t *peer = NULL;
    log_verbose("read bytes from %s\n", conn->addr_str);
    if (conn->state == connection_active) {
        enum relay_result result = establish_session(conn);
        if (result == relay_need_more_data) {
            return;
        }
        if (result == relay_error) {
            start_closing(conn, connection_closing_after_error);
            return;
        }

        result = relay_input(conn, &peer);
        if (result == relay_close_peer && peer) {
            start_closing(peer, connection_closing_by_peer);
        }
        if (result == relay_error) {
            start_closing(conn, connection_closing_after_error);
        }
    }
    finish_closing_if_flushed(conn);
    finish_closing_if_flushed(peer);
}

static void writecb(struct bufferevent *bev, void *ctx) {
    (void) bev;
    finish_closing_if_flushed(ctx);
}

/* Installed in place of writecb while this connection's full output buffer is holding up its peers. */
static void drained_writecb(struct bufferevent *bev, void *ctx) {
    gateway_connection_t *conn = ctx;
    log_verbose("conn %s buffer drained\n", conn->addr_str);
    bufferevent_setcb(bev, readcb, writecb, eventcb, ctx);
    bufferevent_setwatermark(bev, EV_WRITE, 0, 0);

    if (conn->role == role_server) {
        gateway_sessions_resume_clients_of(conn);
        return;
    }
    gateway_connection_t *server = gateway_sessions_find_server(conn->session_key);
    if (server != NULL) {
        log_verbose("re-enabling server %s for client %s\n", server->addr_str, conn->addr_str);
        bufferevent_enable(server->bev, EV_READ);
    }
}

static void eventcb(struct bufferevent *bev, short events, void *ctx) {
    gateway_connection_t *conn = ctx;
    if (events & BEV_EVENT_ERROR) {
        if (errno)
            perror("Error from bufferevent");
    }
    if (!(events & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT))) {
        return;
    }

    log_verbose("error callback for %s\n", conn->addr_str);
    tls_log_error(bev, conn->addr_str);
    if (conn->role == role_server) {
        log_verbose("server %s disconnected\n", conn->addr_str);
    } else if (conn->role == role_client && conn->state != connection_closing_by_peer) {
        log_verbose("client %s disconnected\n", conn->addr_str);
        notify_server_of_client_disconnect(conn);
    }
    if (destroy_connection(conn)) {
        gateway_sessions_print();
    }
}

/****************** LISTENER ******************/

static void accept_conn_cb(
        struct evconnlistener *listener,
        evutil_socket_t fd,
        struct sockaddr *address,
        int socklen,
        void *ctx
) {
    (void) ctx;
    struct event_base *base = evconnlistener_get_base(listener);

    int options = BEV_OPT_CLOSE_ON_FREE;
    if (accept_ssl_ctx != NULL) {
        options |= BEV_OPT_DEFER_CALLBACKS;
    }
    struct bufferevent *bev = tls_bufferevent_new(base, fd, accept_ssl_ctx, BUFFEREVENT_SSL_ACCEPTING, options);
    if (!bev) {
        return;
    }

    gateway_connection_t *conn = malloc(sizeof(gateway_connection_t));
    memset(conn, 0, sizeof(gateway_connection_t));
    conn->bev = bev;
    conn->role = role_unknown;
    conn->state = connection_active;
    address_to_str(address, socklen, conn->addr_str, ADDRESS_STRING_SIZE);

    log_verbose("Got new connection from %s\n", conn->addr_str);

    bufferevent_setcb(bev, readcb, writecb, eventcb, conn);
    bufferevent_enable(bev, EV_READ | EV_WRITE);
}

static void accept_error_cb(struct evconnlistener *listener, void *ctx) {
    (void) ctx;
    struct event_base *base = evconnlistener_get_base(listener);
    int err = EVUTIL_SOCKET_ERROR();
    fprintf(stderr, "Got an error %d (%s) on the listener. "
                    "Shutting down.\n", err, evutil_socket_error_to_string(err));

    event_base_loopexit(base, NULL);
}

/* Returns 0 on success, otherwise the exit code to stop with. */
static int setup_tls(const gateway_config_t *config) {
    char current_wd[MAX_FILE_PATH];
    log_verbose("Loading cert from path: %s\n", config->cert_path);
    log_verbose("Loading key from path: %s\n", config->key_path);
    if (getcwd(current_wd, sizeof(current_wd)) != NULL) {
        log_verbose("Current working directory: %s\n", current_wd);
    }

    enum tls_context_error error;
    accept_ssl_ctx = tls_create_accept_context(config->cert_path, config->key_path, &error);
    switch (error) {
        case tls_context_ok:
            return 0;
        case tls_context_create_failed:
            fprintf(stderr, "Could not create TLS context\n");
            return 1;
        default:
            fprintf(stderr, "Could not configure TLS context: ");
            printf("%s\n", tls_context_error_to_string(error));
            /* the exit code tells the three configuration problems apart */
            return error;
    }
}

int start_gateway(const gateway_config_t *config) {
    printf("Running in gateway mode\n");
    struct evconnlistener *listener;
    struct sockaddr_in6 sin;
    struct event_base *base;

    if (!config->enable_cleartext) {
        int exit_code = setup_tls(config);
        if (exit_code != 0) {
            return exit_code;
        }
    }

    base = event_base_new();
    if (!base) {
        fprintf(stderr, "Couldn't open event base\n");
        return 1;
    }

    gateway_sessions_init();

    memset(&sin, 0, sizeof(sin));
    sin.sin6_family = AF_INET6;
    /* Listen on the given port, on :: */
    sin.sin6_port = htons(config->port);
    listener = evconnlistener_new_bind(base, accept_conn_cb, NULL,
                                       LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, LISTEN_BACKLOG,
                                       (struct sockaddr *) &sin, sizeof(sin));
    if (!listener) {
        perror("Couldn't create listener");
        return 1;
    }

    char addr_str[ADDRESS_STRING_SIZE];
    address_to_str((struct sockaddr *)&sin, sizeof(sin), addr_str, ADDRESS_STRING_SIZE);

    printf("Listening on %s\n", addr_str);
    evconnlistener_set_error_cb(listener, accept_error_cb);

    return event_base_dispatch(base);
}
