#include "tls.h"
#include <stdio.h>
#include <openssl/err.h>
#include "log.h"

static SSL_CTX *create_tls13_context(const SSL_METHOD *method) {
    SSL_CTX *ssl_ctx = SSL_CTX_new(method);
    if (!ssl_ctx) {
        return NULL;
    }

    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();

    SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_3_VERSION);

    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TLSv1_2);
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_TLSv1_1);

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

struct bufferevent *tls_bufferevent_new(
        struct event_base *base,
        evutil_socket_t fd,
        SSL_CTX *ssl_ctx,
        enum bufferevent_ssl_state state,
        int options
) {
    struct bufferevent *bev;

    if (ssl_ctx == NULL) {
        bev = bufferevent_socket_new(base, fd, options);
        if (!bev) {
            perror("Failed to create bufferevent");
        }
        return bev;
    }

    SSL *ssl = SSL_new(ssl_ctx);
    if (ssl == NULL) {
        perror("Failed to create new TLS structure");
        return NULL;
    }

    /* with BEV_OPT_CLOSE_ON_FREE the bufferevent owns the SSL, and libevent frees it if this fails */
    bev = bufferevent_openssl_socket_new(base, fd, ssl, state, options);
    if (!bev) {
        perror("Failed to create TLS-enabled bufferevent");
    }
    return bev;
}

void tls_log_error(struct bufferevent *bev, const char *description) {
    if (!bufferevent_openssl_get_ssl(bev)) {
        return;
    }
    unsigned long openssl_error = bufferevent_get_openssl_error(bev);
    if (openssl_error) {
        log_verbose("%s connection error: %s\n", description, ERR_error_string(openssl_error, NULL));
    }
}
