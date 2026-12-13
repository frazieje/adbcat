#include "gateway.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "gateway_sessions.h"
#include "log.h"
#include "platform.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

/* How long a new connection may take to finish the TLS and adbcat handshakes. */
#define HANDSHAKE_TIMEOUT_SECONDS 10
/* How long a connection that is being closed may stall while receiving its remaining output, or take to hang up. */
#define CLOSE_TIMEOUT_SECONDS 10
/* How long to stop accepting for after accept() fails, e.g. because the process is out of descriptors. */
#define ACCEPT_RETRY_SECONDS 1
/* Descriptors kept back for the listener, stdio, the event loop and files OpenSSL may open. */
#define RESERVED_DESCRIPTORS 32
#define DEFAULT_MAX_CONNECTIONS 992
/* Every connection can hold about 1MB of buffers, so the descriptor limit alone is not a sensible bound. */
#define MAX_CONNECTIONS_CEILING 8192
#define LISTEN_BACKLOG 1024

enum handshake_result { handshake_done, handshake_need_more_data, handshake_failed };

/* NULL when the gateway runs in cleartext mode. */
static SSL_CTX *accept_ssl_ctx;
static size_t connection_count;
static size_t max_connections = DEFAULT_MAX_CONNECTIONS;
static struct event *resume_accept_timer;

static void close_connection(gateway_connection_t *conn);

/****************** FLOW CONTROL ******************/

static int is_backed_up(const gateway_connection_t *conn) {
    return evbuffer_get_length(bufferevent_get_output(conn->bev)) >= MAX_OUTPUT_BUFFER_SIZE;
}

/*
 * Stops reading from `source` because `destination` has too much queued. What `source` has already sent stays
 * in its input buffer, which the read watermark caps. Reading resumes from writecb when the backlog has been
 * written out, or when the destination goes away.
 */
static void pause_sender(gateway_connection_t *source, gateway_connection_t *destination) {
    log_verbose("%s is backed up, pausing %s\n", destination->addr_str, source->addr_str);
    destination->senders_paused = 1;
    bufferevent_setwatermark(destination->bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, 0);
    bufferevent_disable(source->bev, EV_READ);
}

static void resume_reading(gateway_connection_t *conn) {
    if (conn->state == connection_relaying) {
        bufferevent_enable(conn->bev, EV_READ);
        /* input that arrived before the pause is still waiting; run readcb for it from the event loop */
        bufferevent_trigger(conn->bev, EV_READ, BEV_TRIG_IGNORE_WATERMARKS | BEV_TRIG_DEFER_CALLBACKS);
    }
}

/* Resumes every connection that may have been paused on behalf of `destination`. */
static void resume_senders(gateway_connection_t *destination) {
    if (!destination->senders_paused) {
        return;
    }
    destination->senders_paused = 0;
    bufferevent_setwatermark(destination->bev, EV_WRITE, 0, 0);

    const gateway_session_t *session = destination->session;
    if (session == NULL) {
        return;
    }
    log_verbose("%s is no longer backed up\n", destination->addr_str);
    if (destination->role == role_client) {
        resume_reading(session->server);
        return;
    }
    for (gateway_connection_t *client = session->clients; client != NULL; client = client->next) {
        resume_reading(client);
    }
}

/****************** CLOSING ******************/

/* Releases a connection. It must not be part of a session any more. */
static void destroy_connection(gateway_connection_t *conn) {
    log_verbose("closed connection from %s\n", conn->addr_str);
    if (conn->deadline != NULL) {
        event_free(conn->deadline);
    }
    tls_bufferevent_free(conn->bev);
    free(conn);
    connection_count--;
}

static void set_deadline(gateway_connection_t *conn, int seconds) {
    const struct timeval timeout = { seconds, 0 };
    evtimer_add(conn->deadline, &timeout);
}

/* Everything queued for a closing connection has been written: say goodbye and wait for the peer to hang up. */
static void begin_lingering(gateway_connection_t *conn) {
    conn->state = connection_lingering;
    set_deadline(conn, CLOSE_TIMEOUT_SECONDS);
    tls_bufferevent_shutdown_write(conn->bev);
    /*
     * Closing the socket straight away would reset the connection if the peer is still sending, and a reset
     * can destroy data the peer has not read yet. So keep reading (and discarding) until it closes.
     */
    bufferevent_enable(conn->bev, EV_READ);
}

/* Starts closing a connection that is not part of a session: flush what is queued for it, then hang up. */
static void begin_closing(gateway_connection_t *conn) {
    if (conn->state == connection_flushing || conn->state == connection_lingering) {
        return;
    }
    /* it may take as long as it needs to receive what is queued, as long as it keeps receiving */
    const struct timeval stall_timeout = { CLOSE_TIMEOUT_SECONDS, 0 };
    conn->state = connection_flushing;
    bufferevent_disable(conn->bev, EV_READ);
    bufferevent_setwatermark(conn->bev, EV_WRITE, 0, 0);
    bufferevent_set_timeouts(conn->bev, NULL, &stall_timeout);
    evtimer_del(conn->deadline);
    if (evbuffer_get_length(bufferevent_get_output(conn->bev)) == 0) {
        begin_lingering(conn);
    }
}

/* Tells a server that one of its clients is gone, so it can drop the matching adb connection. */
static void send_close_frame(gateway_connection_t *server, uint32_t client_id) {
    const frame_header_t header = { .type = frame_close, .client_id = client_id, .length = 0 };
    unsigned char frame[FRAME_HEADER_SIZE];
    protocol_write_frame_header(frame, &header);
    evbuffer_add(bufferevent_get_output(server->bev), frame, FRAME_HEADER_SIZE);
}

static void leave_session_as_client(gateway_connection_t *client) {
    gateway_session_t *session = client->session;
    char label[SESSION_LABEL_SIZE];
    gateway_session_label(session, label);

    /* nothing more will be sent to this client, so nobody has to wait for it any longer */
    resume_senders(client);
    gateway_session_remove_client(client);
    send_close_frame(session->server, client->client_id);
    printf("session %s: client %" PRIu32 " (%s) left\n", label, client->client_id, client->addr_str);
}

/* A session cannot outlive its server: its clients are disconnected once they have received what is queued. */
static void end_session(gateway_connection_t *server) {
    gateway_session_t *session = server->session;
    char label[SESSION_LABEL_SIZE];
    gateway_session_label(session, label);

    while (session->clients != NULL) {
        gateway_connection_t *client = session->clients;
        gateway_session_remove_client(client);
        begin_closing(client);
    }
    gateway_session_close(session);
    printf("session %s: closed, server %s left\n", label, server->addr_str);
}

static void leave_session(gateway_connection_t *conn) {
    if (conn->session == NULL) {
        return;
    }
    if (conn->role == role_client) {
        leave_session_as_client(conn);
    } else {
        end_session(conn);
    }
    gateway_sessions_log();
}

/* Closes a connection in an orderly way: it stops relaying now and hangs up once its output is written. */
static void close_connection(gateway_connection_t *conn) {
    leave_session(conn);
    begin_closing(conn);
}

/* Closes a connection immediately, dropping whatever is still queued for it. */
static void abort_connection(gateway_connection_t *conn) {
    leave_session(conn);
    destroy_connection(conn);
}

static void deadline_cb(evutil_socket_t fd, short what, void *ctx) {
    (void) fd;
    (void) what;
    gateway_connection_t *conn = ctx;
    log_verbose("%s took too long to %s\n", conn->addr_str,
                conn->state == connection_handshaking ? "complete the handshake" : "close");
    abort_connection(conn);
}

/****************** HANDSHAKE ******************/

static enum handshake_result read_hello(gateway_connection_t *conn) {
    unsigned char hello[HANDSHAKE_HELLO_SIZE];
    struct evbuffer *input = bufferevent_get_input(conn->bev);
    if (evbuffer_get_length(input) < HANDSHAKE_HELLO_SIZE) {
        return handshake_need_more_data;
    }
    evbuffer_remove(input, hello, HANDSHAKE_HELLO_SIZE);
    if (!protocol_hello_has_magic(hello)) {
        log_verbose("%s did not send an adbcat hello\n", conn->addr_str);
        return handshake_failed;
    }
    conn->role = protocol_parse_hello_role(hello);
    if (conn->role == role_unknown) {
        log_verbose("%s announced an unknown role\n", conn->addr_str);
        return handshake_failed;
    }
    return handshake_done;
}

/* A server is given a new session by the gateway. */
static enum handshake_result open_session(gateway_connection_t *server) {
    gateway_session_t *session = gateway_session_open(server);
    if (session == NULL) {
        fprintf(stderr, "could not create a session for %s\n", server->addr_str);
        return handshake_failed;
    }

    unsigned char response[SESSION_RESPONSE_SIZE];
    protocol_write_session_response(response, session->key);
    if (evbuffer_add(bufferevent_get_output(server->bev), response, SESSION_RESPONSE_SIZE) != 0) {
        gateway_session_close(session);
        return handshake_failed;
    }

    char label[SESSION_LABEL_SIZE];
    gateway_session_label(session, label);
    printf("session %s: opened by server %s\n", label, server->addr_str);
    return handshake_done;
}

/* A client names the session it wants to join. */
static enum handshake_result join_session(gateway_connection_t *client) {
    unsigned char session_key[SESSION_KEY_SIZE];
    struct evbuffer *input = bufferevent_get_input(client->bev);
    if (evbuffer_get_length(input) < SESSION_KEY_SIZE) {
        return handshake_need_more_data;
    }
    evbuffer_remove(input, session_key, SESSION_KEY_SIZE);

    gateway_session_t *session = gateway_session_find(session_key);
    if (session == NULL) {
        printf("%s asked for a session that does not exist\n", client->addr_str);
        return handshake_failed;
    }
    char label[SESSION_LABEL_SIZE];
    gateway_session_label(session, label);
    if (!gateway_session_add_client(session, client)) {
        printf("session %s: full, turning away %s\n", label, client->addr_str);
        return handshake_failed;
    }
    printf("session %s: client %" PRIu32 " (%s) joined\n", label, client->client_id, client->addr_str);
    return handshake_done;
}

/* Moves the handshake forward as far as the buffered input allows. */
static enum handshake_result continue_handshake(gateway_connection_t *conn) {
    enum handshake_result result;
    if (conn->role == role_unknown) {
        result = read_hello(conn);
        if (result != handshake_done) {
            return result;
        }
    }

    result = conn->role == role_server ? open_session(conn) : join_session(conn);
    if (result != handshake_done) {
        return result;
    }

    conn->state = connection_relaying;
    evtimer_del(conn->deadline);
    gateway_sessions_log();
    return handshake_done;
}

/****************** RELAYING ******************/

/* Data from a client is a raw byte stream; whatever is buffered becomes one frame for its server. */
static int relay_from_client(gateway_connection_t *client) {
    struct evbuffer *input = bufferevent_get_input(client->bev);
    const size_t length = evbuffer_get_length(input);
    if (length == 0) {
        return 1;
    }

    gateway_connection_t *server = client->session->server;
    struct evbuffer *server_output = bufferevent_get_output(server->bev);
    if (is_backed_up(server)) {
        pause_sender(client, server);
        return 1;
    }

    const frame_header_t header = { .type = frame_forward, .client_id = client->client_id, .length = length };
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    protocol_write_frame_header(header_bytes, &header);
    if (evbuffer_add(server_output, header_bytes, FRAME_HEADER_SIZE) != 0) {
        return 0;
    }
    if (evbuffer_remove_buffer(input, server_output, length) != (int) length) {
        /* the header is already queued, so the server's stream is beyond repair */
        close_connection(server);
        return 0;
    }
    log_verbose("relayed %zu bytes from client %" PRIu32 " to server %s\n", length, client->client_id, server->addr_str);
    return 1;
}

/*
 * Reads the next frame header from a server. Close frames are acted on straight away.
 *
 * @return 1 if a header was consumed, 0 if more data is needed, -1 if the server broke the protocol
 */
static int read_frame_header(gateway_connection_t *server) {
    struct evbuffer *input = bufferevent_get_input(server->bev);
    unsigned char header_bytes[FRAME_HEADER_SIZE];
    frame_header_t header;
    if (evbuffer_get_length(input) < FRAME_HEADER_SIZE) {
        return 0;
    }
    evbuffer_remove(input, header_bytes, FRAME_HEADER_SIZE);
    if (!protocol_parse_frame_header(header_bytes, &header)) {
        log_verbose("server %s sent a malformed frame\n", server->addr_str);
        return -1;
    }

    if (header.type == frame_close) {
        gateway_connection_t *client = gateway_session_find_client(server->session, header.client_id);
        if (client != NULL) {
            log_verbose("server %s closed client %" PRIu32 "\n", server->addr_str, header.client_id);
            close_connection(client);
        }
        return 1;
    }

    server->frame_in_progress = header.length > 0;
    server->frame_client_id = header.client_id;
    server->frame_bytes_remaining = header.length;
    return 1;
}

/* Data from a server arrives in frames that say which client they are for. */
static int relay_from_server(gateway_connection_t *server) {
    struct evbuffer *input = bufferevent_get_input(server->bev);
    for (;;) {
        if (!server->frame_in_progress) {
            const int result = read_frame_header(server);
            if (result < 0) {
                return 0;
            }
            if (result == 0) {
                return 1;
            }
            continue;
        }

        const size_t available = evbuffer_get_length(input);
        if (available == 0) {
            return 1;
        }
        /* the frame length is whatever the server claims: never use it for more than counting */
        const size_t chunk = server->frame_bytes_remaining < available
                             ? (size_t) server->frame_bytes_remaining : available;

        gateway_connection_t *client = gateway_session_find_client(server->session, server->frame_client_id);
        if (client == NULL) {
            /* the client left while this was on its way */
            evbuffer_drain(input, chunk);
        } else if (is_backed_up(client)) {
            pause_sender(server, client);
            return 1;
        } else if (evbuffer_remove_buffer(input, bufferevent_get_output(client->bev), chunk) != (int) chunk) {
            return 0;
        } else {
            log_verbose("relayed %zu bytes from server %s to client %" PRIu32 "\n",
                        chunk, server->addr_str, client->client_id);
        }

        server->frame_bytes_remaining -= chunk;
        server->frame_in_progress = server->frame_bytes_remaining > 0;
    }
}

/****************** BUFFEREVENT CALLBACKS ******************/

static void readcb(struct bufferevent *bev, void *ctx) {
    gateway_connection_t *conn = ctx;
    struct evbuffer *input = bufferevent_get_input(bev);

    if (conn->state == connection_handshaking) {
        const enum handshake_result result = continue_handshake(conn);
        if (result == handshake_need_more_data) {
            return;
        }
        if (result == handshake_failed) {
            close_connection(conn);
            return;
        }
    }

    if (conn->state != connection_relaying) {
        /* a closing connection has nobody left to relay to */
        evbuffer_drain(input, evbuffer_get_length(input));
        return;
    }

    const int ok = conn->role == role_server ? relay_from_server(conn) : relay_from_client(conn);
    if (!ok) {
        close_connection(conn);
    }
}

static void writecb(struct bufferevent *bev, void *ctx) {
    gateway_connection_t *conn = ctx;
    const size_t pending = evbuffer_get_length(bufferevent_get_output(bev));

    if (pending <= MAX_OUTPUT_BUFFER_SIZE / 2) {
        resume_senders(conn);
    }
    if (conn->state == connection_flushing && pending == 0) {
        begin_lingering(conn);
    }
}

static void eventcb(struct bufferevent *bev, short events, void *ctx) {
    gateway_connection_t *conn = ctx;
    if (!(events & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT))) {
        return;
    }
    if (events & BEV_EVENT_ERROR) {
        char reason[256];
        tls_describe_error(bev, reason, sizeof(reason));
        log_verbose("connection error for %s: %s\n", conn->addr_str, reason);
    }
    if (events & BEV_EVENT_TIMEOUT) {
        log_verbose("%s stopped reading, dropping it\n", conn->addr_str);
    }
    abort_connection(conn);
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

    if (connection_count >= max_connections) {
        log_verbose("too many connections, turning one away\n");
        evutil_closesocket(fd);
        return;
    }

    gateway_connection_t *conn = calloc(1, sizeof(gateway_connection_t));
    if (conn != NULL) {
        conn->deadline = evtimer_new(base, deadline_cb, conn);
    }
    if (conn == NULL || conn->deadline == NULL) {
        free(conn);
        evutil_closesocket(fd);
        return;
    }
    conn->bev = tls_bufferevent_accept(base, fd, accept_ssl_ctx);
    if (conn->bev == NULL) {
        event_free(conn->deadline);
        free(conn);
        evutil_closesocket(fd);
        return;
    }
    conn->role = role_unknown;
    conn->state = connection_handshaking;
    address_to_str(address, socklen, conn->addr_str, sizeof(conn->addr_str));
    connection_count++;

    /* lets the kernel notice peers that vanished without closing */
    int enable = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (void *) &enable, sizeof(enable));

    log_verbose("new connection from %s\n", conn->addr_str);

    bufferevent_setcb(conn->bev, readcb, writecb, eventcb, conn);
    const struct timeval stall_timeout = { WRITE_STALL_TIMEOUT_SECONDS, 0 };
    bufferevent_setwatermark(conn->bev, EV_READ, 0, MAX_INPUT_BUFFER_SIZE);
    bufferevent_set_timeouts(conn->bev, NULL, &stall_timeout);
    set_deadline(conn, HANDSHAKE_TIMEOUT_SECONDS);
    bufferevent_enable(conn->bev, EV_READ | EV_WRITE);
}

static void resume_accept_cb(evutil_socket_t fd, short what, void *ctx) {
    (void) fd;
    (void) what;
    evconnlistener_enable(ctx);
}

/*
 * accept() failures are almost always temporary (out of descriptors, a connection reset before it was
 * accepted). Back off for a moment instead of spinning, and keep serving the existing connections.
 */
static void accept_error_cb(struct evconnlistener *listener, void *ctx) {
    (void) ctx;
    const int err = EVUTIL_SOCKET_ERROR();
    const struct timeval retry = { ACCEPT_RETRY_SECONDS, 0 };
    fprintf(stderr, "Got an error %d (%s) on the listener, retrying.\n", err, evutil_socket_error_to_string(err));
    evconnlistener_disable(listener);
    evtimer_add(resume_accept_timer, &retry);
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
            fprintf(stderr, "Could not configure TLS context: %s\n", tls_context_error_to_string(error));
            /* the exit code tells the three configuration problems apart */
            return error;
    }
}

/* Every connection needs a descriptor: use as many as the system allows and never accept more than that. */
static void setup_connection_limit(void) {
    const size_t descriptor_limit = platform_raise_descriptor_limit();
    if (descriptor_limit == 0) {
        return;
    }
    if (descriptor_limit == PLATFORM_NO_DESCRIPTOR_LIMIT
        || descriptor_limit > MAX_CONNECTIONS_CEILING + RESERVED_DESCRIPTORS) {
        max_connections = MAX_CONNECTIONS_CEILING;
    } else if (descriptor_limit > RESERVED_DESCRIPTORS) {
        max_connections = descriptor_limit - RESERVED_DESCRIPTORS;
    } else {
        max_connections = 1;
    }
}

/*
 * Listens on every address of the machine, IPv4 and IPv6, with one socket. Whether an IPv6 socket also
 * takes IPv4 connections by default differs between systems (Windows: no), so ask for it.
 */
static struct evconnlistener *listen_on_all_addresses(struct event_base *base, int port, char *addr_str, size_t addr_str_size) {
    struct sockaddr_in6 sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin6_family = AF_INET6;
    sin.sin6_port = htons(port);
    address_to_str((struct sockaddr *) &sin, sizeof(sin), addr_str, addr_str_size);

    evutil_socket_t fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd == NO_SOCKET) {
        return NULL;
    }
    int v6_only = 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (void *) &v6_only, sizeof(v6_only));
    evutil_make_listen_socket_reuseable(fd);
    if (evutil_make_socket_nonblocking(fd) != 0
        || bind(fd, (struct sockaddr *) &sin, sizeof(sin)) != 0) {
        const int error = EVUTIL_SOCKET_ERROR();
        evutil_closesocket(fd);
        EVUTIL_SET_SOCKET_ERROR(error);
        return NULL;
    }

    struct evconnlistener *listener = evconnlistener_new(
        base, accept_conn_cb, NULL, LEV_OPT_CLOSE_ON_FREE, LISTEN_BACKLOG, fd);
    if (listener == NULL) {
        evutil_closesocket(fd);
    }
    return listener;
}

int start_gateway(const gateway_config_t *config) {
    printf("Running in gateway mode\n");
    struct evconnlistener *listener;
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

    if (!gateway_sessions_init()) {
        fprintf(stderr, "Couldn't allocate the session table\n");
        return 1;
    }
    setup_connection_limit();

    char addr_str[ADDRESS_STRING_SIZE];
    listener = listen_on_all_addresses(base, config->port, addr_str, sizeof(addr_str));
    if (!listener) {
        fprintf(stderr, "Couldn't listen on %s: %s\n", addr_str,
                evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR()));
        return 1;
    }
    resume_accept_timer = evtimer_new(base, resume_accept_cb, listener);
    if (!resume_accept_timer) {
        fprintf(stderr, "Couldn't create timer\n");
        return 1;
    }

    printf("Listening on %s\n", addr_str);
    evconnlistener_set_error_cb(listener, accept_error_cb);

    return event_base_dispatch(base) == 0 ? 0 : 1;
}
