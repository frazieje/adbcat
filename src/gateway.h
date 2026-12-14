#ifndef ADBCAT_GATEWAY_H
#define ADBCAT_GATEWAY_H

typedef struct gateway_config_t {
    /* the port to listen on */
    int port;
    /* path to the TLS certificate chain PEM file */
    const char *cert_path;
    /* path to the TLS private key PEM file */
    const char *key_path;
    /* accept cleartext connections instead of TLS */
    int enable_cleartext;
} gateway_config_t;

/**
 * Start the gateway. The gateway accepts connections from adbcat servers and clients, and relays data between
 * connections with matching session keys.
 *
 * @param config the gateway config
 * @return the process exit code
 */
int start_gateway(const gateway_config_t *config);

#endif //ADBCAT_GATEWAY_H
