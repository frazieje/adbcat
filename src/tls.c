#include "tls.h"
#include <stdio.h>
#include <string.h>
#include <event2/util.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include "platform.h"

#define BUFFEREVENT_OPTIONS (BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS)

static SSL_CTX *create_tls13_context(const SSL_METHOD *method) {
    SSL_CTX *ssl_ctx = SSL_CTX_new(method);
    if (!ssl_ctx) {
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION) != 1) {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
    return ssl_ctx;
}

SSL_CTX *tls_create_connect_context(void) {
    SSL_CTX *ssl_ctx = create_tls13_context(TLS_client_method());
    if (!ssl_ctx) {
        return NULL;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_set_default_verify_paths(ssl_ctx) != 1) {
        SSL_CTX_free(ssl_ctx);
        return NULL;
    }
#if defined(_WIN32) && OPENSSL_VERSION_NUMBER >= 0x30200000L
    /*
     * OpenSSL's default paths point into the directory tree it was built for, which does not exist on a
     * user's machine. The certificates Windows itself trusts are what a user expects to count.
     */
    if (SSL_CTX_load_verify_store(ssl_ctx, "org.openssl.winstore://") != 1) {
        ERR_clear_error();
    }
#endif

    return ssl_ctx;
}

SSL_CTX *tls_create_accept_context(const char *cert_path, const char *key_path, enum tls_context_error *error) {
    SSL_CTX *ssl_ctx = create_tls13_context(TLS_server_method());
    if (!ssl_ctx) {
        *error = tls_context_create_failed;
        return NULL;
    }

    if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_path) != 1) {
        *error = tls_context_certificate_failed;
    } else if (SSL_CTX_use_PrivateKey_file(ssl_ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        *error = tls_context_key_failed;
    } else if (SSL_CTX_check_private_key(ssl_ctx) != 1) {
        *error = tls_context_key_mismatch;
    } else {
        *error = tls_context_ok;
        return ssl_ctx;
    }

    SSL_CTX_free(ssl_ctx);
    return NULL;
}

const char *tls_context_error_to_string(enum tls_context_error error) {
    switch (error) {
        case tls_context_ok:
            return "No error";
        case tls_context_create_failed:
            return "Could not create TLS context";
        case tls_context_certificate_failed:
            return "Problem loading TLS certificate file";
        case tls_context_key_failed:
            return "Problem loading TLS key file";
        case tls_context_key_mismatch:
            return "Private key check failed";
        default:
            return "Unknown error";
    }
}

static void report_openssl_failure(const char *what) {
    char reason[256];
    ERR_error_string_n(ERR_get_error(), reason, sizeof(reason));
    fprintf(stderr, "%s: %s\n", what, reason);
}

/* Makes the handshake fail unless the peer's certificate is valid for `hostname`. */
static int require_certificate_for(SSL *ssl, const char *hostname) {
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    /* Certificates name IP addresses and DNS names differently, and SNI is only defined for DNS names. */
    if (X509_VERIFY_PARAM_set1_ip_asc(param, hostname) == 1) {
        return 1;
    }
    ERR_clear_error();
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
#if OPENSSL_VERSION_MAJOR >= 4
    const int name_set = SSL_set1_dnsname(ssl, hostname);
#else
    const int name_set = SSL_set1_host(ssl, hostname);
#endif
    return name_set == 1 && SSL_set_tlsext_host_name(ssl, hostname) == 1;
}

static struct bufferevent *wrap_ssl(
        struct event_base *base,
        evutil_socket_t fd,
        SSL *ssl,
        enum bufferevent_ssl_state state
) {
    /*
     * The bufferevent takes ownership of the SSL. libevent frees it when creation fails, too, but leaves the
     * socket open.
     */
    struct bufferevent *bev = bufferevent_openssl_socket_new(base, fd, ssl, state, BUFFEREVENT_OPTIONS);
    if (!bev) {
        fprintf(stderr, "Failed to create TLS-enabled bufferevent\n");
    }
    return bev;
}

static struct bufferevent *new_cleartext(struct event_base *base, evutil_socket_t fd) {
    struct bufferevent *bev = bufferevent_socket_new(base, fd, BUFFEREVENT_OPTIONS);
    if (!bev) {
        fprintf(stderr, "Failed to create bufferevent\n");
    }
    return bev;
}

struct bufferevent *tls_bufferevent_accept(struct event_base *base, evutil_socket_t fd, SSL_CTX *ssl_ctx) {
    if (ssl_ctx == NULL) {
        return new_cleartext(base, fd);
    }
    SSL *ssl = SSL_new(ssl_ctx);
    if (ssl == NULL) {
        report_openssl_failure("Failed to create new TLS structure");
        return NULL;
    }
    return wrap_ssl(base, fd, ssl, BUFFEREVENT_SSL_ACCEPTING);
}

struct bufferevent *tls_bufferevent_connect(struct event_base *base, SSL_CTX *ssl_ctx, const char *hostname) {
    if (ssl_ctx == NULL) {
        return new_cleartext(base, -1);
    }
    SSL *ssl = SSL_new(ssl_ctx);
    if (ssl == NULL) {
        report_openssl_failure("Failed to create new TLS structure");
        return NULL;
    }
    if (!require_certificate_for(ssl, hostname)) {
        report_openssl_failure("Failed to set the expected gateway host name");
        SSL_free(ssl);
        return NULL;
    }
    return wrap_ssl(base, -1, ssl, BUFFEREVENT_SSL_CONNECTING);
}

static void send_close_notify(struct bufferevent *bev) {
    SSL *ssl = bufferevent_openssl_get_ssl(bev);
    if (ssl == NULL || !SSL_is_init_finished(ssl)) {
        return;
    }
    /*
     * One call sends our close_notify. We do not wait for the peer's: marking it as received keeps OpenSSL
     * from treating the missing reply as an error.
     */
    SSL_set_shutdown(ssl, SSL_get_shutdown(ssl) | SSL_RECEIVED_SHUTDOWN);
    SSL_shutdown(ssl);
    ERR_clear_error();
}

void tls_bufferevent_shutdown_write(struct bufferevent *bev) {
    SSL *ssl = bufferevent_openssl_get_ssl(bev);
    if (ssl != NULL && SSL_is_init_finished(ssl)) {
        /* Unlike send_close_notify() the peer's close_notify is still wanted, it is how its EOF arrives. */
        SSL_shutdown(ssl);
        ERR_clear_error();
    }
    evutil_socket_t fd = bufferevent_getfd(bev);
    if (fd != NO_SOCKET) {
        shutdown(fd, SOCKET_SHUTDOWN_WRITE);
    }
}

void tls_bufferevent_free(struct bufferevent *bev) {
    send_close_notify(bev);
    bufferevent_free(bev);
}

void tls_describe_error(struct bufferevent *bev, char *buffer, size_t buffer_size) {
    unsigned long openssl_error = 0;
    if (bufferevent_openssl_get_ssl(bev)) {
        /* drain the queue: the first entry is the most specific one */
        unsigned long next = bufferevent_get_openssl_error(bev);
        openssl_error = next;
        while (next) {
            next = bufferevent_get_openssl_error(bev);
        }
    }
    if (openssl_error) {
        ERR_error_string_n(openssl_error, buffer, buffer_size);
        return;
    }
    int socket_error = bufferevent_socket_get_dns_error(bev);
    if (socket_error) {
        snprintf(buffer, buffer_size, "%s", evutil_gai_strerror(socket_error));
        return;
    }
    socket_error = EVUTIL_SOCKET_ERROR();
    snprintf(buffer, buffer_size, "%s", socket_error ? evutil_socket_error_to_string(socket_error) : "connection closed");
}
