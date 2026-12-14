#ifndef ADBCAT_CLIENT_H
#define ADBCAT_CLIENT_H

#include <sys/socket.h>

typedef struct client_config_t {
    /* the local port adb commands are accepted on */
    int local_port;
    /* the name the gateway's certificate has to be valid for */
    const char *gateway_host;
    struct sockaddr *gateway_addr;
    socklen_t gateway_addr_len;
    /* the session to join, SESSION_KEY_SIZE bytes */
    const unsigned char *session_key;
    /* talk to the gateway in cleartext instead of TLS */
    int enable_cleartext;
} client_config_t;

/**
 * Start the client. The client listens on the loopback interface for adb connections and tunnels each of them through its own
 * gateway connection to the server sharing the given session.
 *
 * @return the process exit code
 */
int start_client(const client_config_t *config);

#endif //ADBCAT_CLIENT_H
