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
 * Creates a bufferevent for an accepted socket. It speaks TLS when `ssl_ctx` is given and cleartext when it is
 * NULL. Takes ownership of `fd` only on success.
 *
 * @return NULL on failure, after reporting the reason on stderr
 */
struct bufferevent *tls_bufferevent_accept(struct event_base *base, evutil_socket_t fd, SSL_CTX *ssl_ctx);

/**
 * Creates a bufferevent that is ready for bufferevent_socket_connect(). It speaks TLS when `ssl_ctx` is given
 * and cleartext when it is NULL.
 *
 * @param hostname the name (or IP address) the peer's certificate has to be valid for; ignored for cleartext
 * @return NULL on failure, after reporting the reason on stderr
 */
struct bufferevent *tls_bufferevent_connect(struct event_base *base, SSL_CTX *ssl_ctx, const char *hostname);

/**
 * Tells the peer that no more data will follow (TLS close_notify, then a TCP FIN). Everything written to the
 * bufferevent must already have been flushed. The bufferevent can still be read from afterwards.
 */
void tls_bufferevent_shutdown_write(struct bufferevent *bev);

/** Sends a TLS close_notify if the bufferevent speaks TLS, then frees it. */
void tls_bufferevent_free(struct bufferevent *bev);

/**
 * Describes why a bufferevent reported BEV_EVENT_ERROR: the pending TLS error if there is one, otherwise the
 * socket error. `buffer` is always NUL terminated.
 */
void tls_describe_error(struct bufferevent *bev, char *buffer, size_t buffer_size);

#endif //ADBCAT_TLS_H
