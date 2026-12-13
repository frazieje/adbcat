#ifndef ADBCAT_SERVER_H
#define ADBCAT_SERVER_H

#include <sys/socket.h>

typedef struct server_config_t {
    /* the port of the local adb server to share */
    int adb_server_port;
    /* the name the gateway's certificate has to be valid for */
    const char *gateway_host;
    struct sockaddr *gateway_addr;
    socklen_t gateway_addr_len;
    /* talk to the gateway in cleartext instead of TLS */
    int enable_cleartext;
} server_config_t;

/**
 * Start the server. The server registers a new session with the gateway and relays data between the clients
 * that join it and the local adb server, using one connection to the adb server per client.
 *
 * @return the process exit code
 */
int start_server(const server_config_t *config);

#endif //ADBCAT_SERVER_H
