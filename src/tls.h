#ifndef ADBCAT_TLS_H
#define ADBCAT_TLS_H

#include <event2/bufferevent.h>
#include <event2/bufferevent_ssl.h>
#include <event2/event.h>
#include <openssl/ssl.h>

/* The values of the configuration errors double as the gateway's exit codes. */
enum tls_context_error {
    tls_context_ok = 0,
    tls_context_certificate_failed = 1,
    tls_context_key_failed = 2,
    tls_context_key_mismatch = 3,
    tls_context_create_failed = 4
};

/**
 * Creates the TLS context used by clients and servers to connect to a gateway. The gateway's certificate is
 * verified against the system trust store.
 *
 * @return NULL on failure
 */
SSL_CTX *tls_create_connect_context(void);

/**
 * Creates the TLS context the gateway accepts connections with.
 *
 * @param cert_path path to the certificate chain PEM file
 * @param key_path path to the private key PEM file
 * @param error set to the reason when NULL is returned
 * @return NULL on failure
 */
SSL_CTX *tls_create_accept_context(const char *cert_path, const char *key_path, enum tls_context_error *error);

const char *tls_context_error_to_string(enum tls_context_error error);

/**
 * Creates a socket bufferevent that speaks TLS when `ssl_ctx` is given and cleartext when it is NULL.
 *
 * @param fd an existing socket, or -1 to connect later with bufferevent_socket_connect()
 * @param state BUFFEREVENT_SSL_ACCEPTING or BUFFEREVENT_SSL_CONNECTING; ignored for cleartext
 * @return NULL on failure, after reporting the reason on stderr
 */
struct bufferevent *tls_bufferevent_new(
        struct event_base *base,
        evutil_socket_t fd,
        SSL_CTX *ssl_ctx,
        enum bufferevent_ssl_state state,
        int options
);

/** Logs the pending OpenSSL error of a TLS bufferevent, if there is one. */
void tls_log_error(struct bufferevent *bev, const char *description);

#endif //ADBCAT_TLS_H
