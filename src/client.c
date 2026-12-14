#include "client.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "log.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

#define LISTEN_BACKLOG 128
/* How long the surviving end of a tunnel may take to accept the data still queued for it. */
#define FLUSH_TIMEOUT_SECONDS 10

/*
 * Every local adb connection is paired with its own connection to the gateway; bytes read from one are
 * written to the other. When one of the two closes, the other is closed as soon as it has been sent
 * everything that was read before. A closed end is NULL.
 */
typedef struct tunnel_t {
    struct bufferevent *local_bev;
    struct bufferevent *gateway_bev;
    int gateway_connected;
    int received_from_gateway;
} tunnel_t;

static struct {
    const char *gateway_host;
    struct sockaddr *gateway_addr;
    socklen_t gateway_addr_len;
    unsigned char session_key[SESSION_KEY_SIZE];
    /* NULL when talking to the gateway in cleartext */
    SSL_CTX *ssl_ctx;
} client;

static struct bufferevent *other_end(const tunnel_t *tunnel, const struct bufferevent *bev) {
    return bev == tunnel->local_bev ? tunnel->gateway_bev : tunnel->local_bev;
}

static void free_end(tunnel_t *tunnel, struct bufferevent *bev) {
    if (bev == tunnel->gateway_bev) {
        tls_bufferevent_free(bev);
        tunnel->gateway_bev = NULL;
    } else {
        bufferevent_free(bev);
        tunnel->local_bev = NULL;
    }
}

/* Moves everything read on one end of a tunnel to the other end. */
static void forward(tunnel_t *tunnel, struct bufferevent *from) {
    struct bufferevent *to = other_end(tunnel, from);
    struct evbuffer *src = bufferevent_get_input(from);
    if (to == NULL) {
        evbuffer_drain(src, evbuffer_get_length(src));
        return;
    }

    struct evbuffer *dst = bufferevent_get_output(to);
    evbuffer_add_buffer(dst, src);
    if (evbuffer_get_length(dst) >= MAX_OUTPUT_BUFFER_SIZE) {
        /* The other end is not keeping up: stop reading until it has written out part of its backlog. */
        bufferevent_setwatermark(to, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, 0);
        bufferevent_disable(from, EV_READ);
    }
}

/* Closes one end of a tunnel and, once it has nothing left to write, the other. */
static void close_end(tunnel_t *tunnel, struct bufferevent *bev) {
    struct bufferevent *other = other_end(tunnel, bev);
    if (other != NULL) {
        forward(tunnel, bev);
    }
    free_end(tunnel, bev);

    if (other != NULL && evbuffer_get_length(bufferevent_get_output(other)) > 0) {
        /* writecb or eventcb finishes the job */
        const struct timeval flush_timeout = { FLUSH_TIMEOUT_SECONDS, 0 };
        bufferevent_disable(other, EV_READ);
        bufferevent_setwatermark(other, EV_WRITE, 0, 0);
        bufferevent_set_timeouts(other, NULL, &flush_timeout);
        return;
    }
    if (other != NULL) {
        free_end(tunnel, other);
    }
    free(tunnel);
}

static void readcb(struct bufferevent *bev, void *ctx) {
    tunnel_t *tunnel = ctx;
    if (bev == tunnel->gateway_bev) {
        tunnel->received_from_gateway = 1;
    }
    forward(tunnel, bev);
}

static void writecb(struct bufferevent *bev, void *ctx) {
    tunnel_t *tunnel = ctx;
    struct bufferevent *other = other_end(tunnel, bev);
    const size_t pending = evbuffer_get_length(bufferevent_get_output(bev));

    if (other == NULL) {
        if (pending == 0) {
            close_end(tunnel, bev);
        }
        return;
    }
    if (pending <= MAX_OUTPUT_BUFFER_SIZE / 2) {
        /* caught up: let the other end read again in case it was paused */
        bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
        bufferevent_enable(other, EV_READ);
    }
}

static void report_gateway_close(const tunnel_t *tunnel, struct bufferevent *bev, short what) {
    char reason[256];
    if (what & BEV_EVENT_ERROR) {
        tls_describe_error(bev, reason, sizeof(reason));
        if (!tunnel->gateway_connected) {
            fprintf(stderr, "Could not connect to the gateway: %s\n", reason);
        } else {
            log_verbose("gateway connection error: %s\n", reason);
        }
    } else if (!tunnel->received_from_gateway && tunnel->local_bev != NULL) {
        fprintf(stderr, "The gateway closed the connection without an answer. "
                        "Check the session key and that the sharing side is still running.\n");
    }
}

static void eventcb(struct bufferevent *bev, short what, void *ctx) {
    tunnel_t *tunnel = ctx;
    const int is_gateway = bev == tunnel->gateway_bev;

    if ((what & BEV_EVENT_CONNECTED) && is_gateway) {
        tunnel->gateway_connected = 1;
    }

    if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT)) {
        if (is_gateway) {
            report_gateway_close(tunnel, bev, what);
        }
        close_end(tunnel, bev);
    }
}

/* A local adb client connected: open a gateway connection for it and tie the two together. */
static void accept_conn_cb(
    struct evconnlistener *listener,
    evutil_socket_t fd,
    struct sockaddr *address,
    int socklen,
    void *ctx
) {
    (void) address;
    (void) socklen;
    (void) ctx;
    struct event_base *base = evconnlistener_get_base(listener);

    tunnel_t *tunnel = calloc(1, sizeof(tunnel_t));
    if (tunnel == NULL) {
        evutil_closesocket(fd);
        return;
    }
    tunnel->local_bev = bufferevent_socket_new(base, fd, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
    if (tunnel->local_bev == NULL) {
        evutil_closesocket(fd);
        free(tunnel);
        return;
    }
    tunnel->gateway_bev = tls_bufferevent_connect(base, client.ssl_ctx, client.gateway_host);
    if (tunnel->gateway_bev == NULL) {
        bufferevent_free(tunnel->local_bev);
        free(tunnel);
        return;
    }

    /*
     * The hello is queued before anything else can be: libevent may start writing out the buffer as soon as
     * the connection is up, before any callback of ours gets to run.
     */
    unsigned char hello[CLIENT_HELLO_SIZE];
    protocol_write_client_hello(hello, client.session_key);
    if (evbuffer_add(bufferevent_get_output(tunnel->gateway_bev), hello, CLIENT_HELLO_SIZE) != 0) {
        bufferevent_free(tunnel->gateway_bev);
        bufferevent_free(tunnel->local_bev);
        free(tunnel);
        return;
    }

    bufferevent_setcb(tunnel->local_bev, readcb, writecb, eventcb, tunnel);
    bufferevent_setcb(tunnel->gateway_bev, readcb, writecb, eventcb, tunnel);
    bufferevent_setwatermark(tunnel->local_bev, EV_READ, 0, MAX_INPUT_BUFFER_SIZE);
    bufferevent_setwatermark(tunnel->gateway_bev, EV_READ, 0, MAX_INPUT_BUFFER_SIZE);
    bufferevent_enable(tunnel->local_bev, EV_READ | EV_WRITE);
    bufferevent_enable(tunnel->gateway_bev, EV_READ | EV_WRITE);

    if (bufferevent_socket_connect(tunnel->gateway_bev, client.gateway_addr, (int) client.gateway_addr_len) < 0) {
        fprintf(stderr, "Could not connect to the gateway\n");
        bufferevent_free(tunnel->gateway_bev);
        bufferevent_free(tunnel->local_bev);
        free(tunnel);
    }
}

static void accept_error_cb(struct evconnlistener *listener, void *ctx) {
    (void) listener;
    (void) ctx;
    const int err = EVUTIL_SOCKET_ERROR();
    fprintf(stderr, "Got an error %d (%s) on the listener.\n", err, evutil_socket_error_to_string(err));
}

/*
 * Whoever can connect to the listener is talking to the remote adb server, so it is only ever bound to the
 * loopback interface.
 */
static struct evconnlistener *listen_on_loopback(struct event_base *base, int family, int port) {
    struct sockaddr_storage storage;
    int address_size;
    memset(&storage, 0, sizeof(storage));
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) &storage;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = in6addr_loopback;
        sin6->sin6_port = htons(port);
        address_size = sizeof(*sin6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *) &storage;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin->sin_port = htons(port);
        address_size = sizeof(*sin);
    }

    struct evconnlistener *listener = evconnlistener_new_bind(
        base, accept_conn_cb, NULL, LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, LISTEN_BACKLOG,
        (struct sockaddr *) &storage, address_size);
    if (listener == NULL) {
        return NULL;
    }
    evconnlistener_set_error_cb(listener, accept_error_cb);

    char addr_str[ADDRESS_STRING_SIZE];
    address_to_str((struct sockaddr *) &storage, address_size, addr_str, sizeof(addr_str));
    printf("Listening on %s\n", addr_str);
    return listener;
}

int start_client(const client_config_t *config) {
    printf("Running in client mode\n");

    client.gateway_host = config->gateway_host;
    client.gateway_addr = config->gateway_addr;
    client.gateway_addr_len = config->gateway_addr_len;
    memcpy(client.session_key, config->session_key, SESSION_KEY_SIZE);

    if (!config->enable_cleartext) {
        client.ssl_ctx = tls_create_connect_context();
        if (!client.ssl_ctx) {
            fprintf(stderr, "Could not create TLS context\n");
            return 1;
        }
    }

    struct event_base *base = event_base_new();
    if (!base) {
        fprintf(stderr, "Couldn't open event base\n");
        return 1;
    }

    if (listen_on_loopback(base, AF_INET, config->local_port) == NULL) {
        fprintf(stderr, "Couldn't listen on 127.0.0.1:%d: %s\n",
                config->local_port, evutil_socket_error_to_string(EVUTIL_SOCKET_ERROR()));
        return 1;
    }
    /* IPv6 may be unavailable, and IPv4 loopback is what adb uses */
    listen_on_loopback(base, AF_INET6, config->local_port);

    return event_base_dispatch(base) == 0 ? 0 : 1;
}
