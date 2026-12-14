#ifndef ADBCAT_GATEWAY_SESSIONS_H
#define ADBCAT_GATEWAY_SESSIONS_H

#include <stdint.h>
#include <event2/bufferevent.h>
#include "protocol.h"
#include "utils.h"

/*
 * The gateway's view of who is connected: for every session key at most one server connection and a list of
 * client connections.
 */

enum gateway_connection_state {
    connection_active,
    /* The gateway is dropping the connection because of a protocol or relay error. */
    connection_closing_after_error,
    /* The other end of the relay asked for this connection to be closed. */
    connection_closing_by_peer
};

/* The frame a connection is currently relaying to its peer. */
typedef struct gateway_relay_progress_t {
    int in_progress;
    frame_header_t header;
    /* Whether the frame header still has to be generated for the peer (data arriving from a client is raw). */
    int needs_header;
    uint64_t bytes_sent;
} gateway_relay_progress_t;

typedef struct gateway_connection_t {
    struct bufferevent *bev;
    char addr_str[ADDRESS_STRING_SIZE];
    unsigned char session_key[SESSION_KEY_SIZE];
    enum connection_role role;
    enum gateway_connection_state state;
    gateway_relay_progress_t relay;
    /* Links between the clients of one session. */
    struct gateway_connection_t *prev;
    struct gateway_connection_t *next;
} gateway_connection_t;

void gateway_sessions_init(void);

/**
 * Registers a connection under its session key according to its role.
 *
 * @return 1 if the connection was added, 0 if it was already registered
 */
int gateway_sessions_add(gateway_connection_t *conn);

/**
 * @return 1 if the connection was registered and has been removed, 0 otherwise
 */
int gateway_sessions_remove(gateway_connection_t *conn);

/** The id a client is known by in frames exchanged with its server. */
uint32_t gateway_client_id(const gateway_connection_t *client);

gateway_connection_t *gateway_sessions_find_server(const unsigned char *session_key);

gateway_connection_t *gateway_sessions_find_client(const unsigned char *session_key, uint32_t client_id);

/** Resumes reading from the clients that were paused while `server`'s output buffer was full. */
void gateway_sessions_resume_clients_of(const gateway_connection_t *server);

/** Prints every registered connection to stdout. */
void gateway_sessions_print(void);

#endif //ADBCAT_GATEWAY_SESSIONS_H
