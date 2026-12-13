#include "client.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <openssl/ssl.h>
#include "adbcat.h"
#include "log.h"
#include "protocol.h"
#include "tls.h"
#include "utils.h"

#define LISTEN_BACKLOG 8192

/*
 * Every local adb connection is paired with its own connection to the gateway. A tunnel end is one of the two
 * connections of such a pair; bytes read from one end are written to the other.
 */
typedef struct tunnel_end_t {
    struct tunnel_end_t *peer;
    struct bufferevent *bev;
    /* The session to announce once connected. Empty for the local end, which has no handshake. */
    unsigned char session_key[SESSION_KEY_SIZE];
} tunnel_end_t;

typedef struct client_settings_t {
    struct sockaddr *gateway_addr;
    socklen_t gateway_addr_len;
    unsigned char session_key[SESSION_KEY_SIZE];
    /* NULL when talking to the gateway in cleartext */
    SSL_CTX *ssl_ctx;
} client_settings_t;

static client_settings_t client_settings;

static void drained_writecb(struct bufferevent *bev, void *ctx);

static void eventcb(struct bufferevent *bev, short what, void *ctx);

/* Moves everything read on one end of a tunnel to the other end. */
static void readcb(struct bufferevent *bev, void *ctx) {
    tunnel_end_t *end = ctx;
    struct bufferevent *peer_bev = end->peer->bev;
    struct evbuffer *src = bufferevent_get_input(bev);
    struct evbuffer *dst = bufferevent_get_output(peer_bev);

    evbuffer_add_buffer(dst, src);

    if (evbuffer_get_length(dst) >= MAX_OUTPUT_BUFFER_SIZE) {
        /* The peer is not keeping up: stop reading until it has written out part of its backlog. */
        bufferevent_setcb(peer_bev, readcb, drained_writecb, eventcb, end->peer);
        bufferevent_setwatermark(peer_bev, EV_WRITE, MAX_OUTPUT_BUFFER_SIZE / 2, MAX_OUTPUT_BUFFER_SIZE);
        bufferevent_disable(bev, EV_READ);
    }
}

/* Installed while this end's full output buffer is holding up its peer. */
static void drained_writecb(struct bufferevent *bev, void *ctx) {
    tunnel_end_t *end = ctx;
    bufferevent_setcb(bev, readcb, NULL, eventcb, end);
    bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
    bufferevent_enable(end->peer->bev, EV_READ);
}

/* Installed on the surviving end of a tunnel: releases it once its remaining output is written. */
static void close_on_finished_writecb(struct bufferevent *bev, void *ctx) {
    tunnel_end_t *end = ctx;
    if (evbuffer_get_length(bufferevent_get_output(bev)) == 0) {
        bufferevent_free(bev);
        free(end);
    }
}

static void send_hello(tunnel_end_t *gateway_end) {
    unsigned char hello[CLIENT_HELLO_SIZE];
    protocol_write_client_hello(hello, gateway_end->session_key);
    evbuffer_prepend(bufferevent_get_output(gateway_end->bev), hello, CLIENT_HELLO_SIZE);
}

/* Closes one end of a tunnel and, once it has nothing left to write, the other. */
static void close_tunnel_from(tunnel_end_t *end) {
    // FIXME(#14): when the peer outlives this end it is left pointing at freed memory
    tunnel_end_t *peer = end->peer;
    /* Flush all pending data */
    readcb(end->bev, end);
    if (evbuffer_get_length(bufferevent_get_output(peer->bev))) {
        bufferevent_setcb(peer->bev, NULL, close_on_finished_writecb, eventcb, peer);
        bufferevent_disable(peer->bev, EV_READ);
    } else {
        bufferevent_free(peer->bev);
        free(peer);
    }
    bufferevent_free(end->bev);
    free(end);
}

static void eventcb(struct bufferevent *bev, short what, void *ctx) {
    tunnel_end_t *end = ctx;

    if ((what & BEV_EVENT_CONNECTED) && !session_key_is_empty(end->session_key)) {
        send_hello(end);
    }

    if (what & (BEV_EVENT_EOF | BEV_EVENT_ERROR)) {
        if (what & BEV_EVENT_ERROR) {
            tls_log_error(bev, "gateway");
            if (errno)
                perror("connection error");
        }
        close_tunnel_from(end);
    }
}

static tunnel_end_t *tunnel_end_new(struct bufferevent *bev, const unsigned char *session_key) {
    tunnel_end_t *end = malloc(sizeof(tunnel_end_t));
    end->peer = NULL;
    end->bev = bev;
    if (session_key != NULL) {
        memcpy(end->session_key, session_key, SESSION_KEY_SIZE);
    } else {
        session_key_clear(end->session_key);
    }
    return end;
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
    const int options = BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS;

    struct bufferevent *local_bev = bufferevent_socket_new(base, fd, options);

    struct bufferevent *gateway_bev = tls_bufferevent_new(
        base, -1, client_settings.ssl_ctx, BUFFEREVENT_SSL_CONNECTING, options);
    if (!gateway_bev) {
        return;
    }

    if (bufferevent_socket_connect(gateway_bev, client_settings.gateway_addr,
                                   (int) client_settings.gateway_addr_len) < 0) {
        perror("bufferevent_socket_connect");
        bufferevent_free(gateway_bev);
        bufferevent_free(local_bev);
        return;
    }

    tunnel_end_t *local_end = tunnel_end_new(local_bev, NULL);
    tunnel_end_t *gateway_end = tunnel_end_new(gateway_bev, client_settings.session_key);
    local_end->peer = gateway_end;
    gateway_end->peer = local_end;

    bufferevent_setcb(local_bev, readcb, NULL, eventcb, local_end);
    bufferevent_setcb(gateway_bev, readcb, NULL, eventcb, gateway_end);

    bufferevent_enable(local_bev, EV_READ | EV_WRITE);
    bufferevent_enable(gateway_bev, EV_READ | EV_WRITE);
}

static void accept_error_cb(struct evconnlistener *listener, void *ctx) {
    (void) ctx;
    struct event_base *base = evconnlistener_get_base(listener);
    int err = EVUTIL_SOCKET_ERROR();
    fprintf(stderr, "Got an error %d (%s) on the listener. "
            "Shutting down.\n", err, evutil_socket_error_to_string(err));

    event_base_loopexit(base, NULL);
}

int start_client(const client_config_t *config) {
    printf("Running in client mode\n");
    struct evconnlistener *listener;
    struct sockaddr_in6 sin;
    struct event_base *base;

    client_settings.gateway_addr = config->gateway_addr;
    client_settings.gateway_addr_len = config->gateway_addr_len;
    memcpy(client_settings.session_key, config->session_key, SESSION_KEY_SIZE);

    if (!config->enable_cleartext) {
        client_settings.ssl_ctx = tls_create_connect_context();
        if (!client_settings.ssl_ctx)
            return 1;
    }

    base = event_base_new();
    if (!base) {
        fprintf(stderr, "Couldn't open event base\n");
        return 1;
    }

    memset(&sin, 0, sizeof(sin));
    sin.sin6_family = AF_INET6;
    /* Listen on the given port, on :: */
    sin.sin6_port = htons(config->local_port);

    listener = evconnlistener_new_bind(base, accept_conn_cb, NULL,
                                       LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE, LISTEN_BACKLOG,
                                       (struct sockaddr *) &sin, sizeof(sin));
    if (!listener) {
        perror("Couldn't create listener");
        return 1;
    }

    char addr_str[ADDRESS_STRING_SIZE];
    address_to_str((struct sockaddr *) &sin, sizeof(sin), addr_str, ADDRESS_STRING_SIZE);

    printf("Listening on %s\n", addr_str);
    evconnlistener_set_error_cb(listener, accept_error_cb);

    return event_base_dispatch(base);
}
