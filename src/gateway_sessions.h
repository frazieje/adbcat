#ifndef ADBCAT_GATEWAY_SESSIONS_H
#define ADBCAT_GATEWAY_SESSIONS_H

#include <stddef.h>
#include <stdint.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include "protocol.h"
#include "utils.h"

/*
 * The gateway's view of who is connected. A session is created when a server connects and lives exactly as
 * long as that server's connection; clients join an existing session by its key.
 */

#define MAX_CLIENTS_PER_SESSION 256

enum gateway_connection_state {
    /* waiting for the hello; not part of a session yet */
    connection_handshaking,
    /* part of a session, relaying data */
    connection_relaying,
    /* no longer part of a session; waiting for queued output to be written */
    connection_flushing,
    /* everything is written and our end is shut down; waiting for the peer to close */
    connection_lingering
};

struct gateway_session_t;

typedef struct gateway_connection_t {
    struct bufferevent *bev;
    /* Fires when the connection has taken too long to finish its handshake or to close. */
    struct event *deadline;
    char addr_str[ADDRESS_STRING_SIZE];
    enum connection_role role;
    enum gateway_connection_state state;
    /* The session this connection is part of. Set exactly while state is connection_relaying. */
    struct gateway_session_t *session;

    /* Clients only: the id the client is known by in frames exchanged with its server. */
    uint32_t client_id;
    /* Clients only: links between the clients of one session. */
    struct gateway_connection_t *prev;
    struct gateway_connection_t *next;

    /* Servers only: the forward frame whose payload is currently being received. */
    int frame_in_progress;
    uint32_t frame_client_id;
    uint64_t frame_bytes_remaining;

    /* Set while reading from the connections that send to this one is paused because its output is backed up. */
    int senders_paused;
} gateway_connection_t;

typedef struct gateway_session_t {
    unsigned char key[SESSION_KEY_SIZE];
    gateway_connection_t *server;
    gateway_connection_t *clients;
    size_t client_count;
} gateway_session_t;

/** @return 1 on success, 0 on failure */
int gateway_sessions_init(void);

/**
 * Creates a session with a fresh random key for the given server connection and makes the connection part
 * of it.
 *
 * @return NULL on failure
 */
gateway_session_t *gateway_session_open(gateway_connection_t *server);

/**
 * Ends a session. All of its clients must have been removed already. The server connection is no longer
 * part of a session afterwards.
 */
void gateway_session_close(gateway_session_t *session);

/** @return NULL if there is no session with this key */
gateway_session_t *gateway_session_find(const unsigned char *session_key);

/**
 * Makes a client connection part of a session and assigns its client id.
 *
 * @return 1 on success, 0 if the session has no room for another client
 */
int gateway_session_add_client(gateway_session_t *session, gateway_connection_t *client);

/** Takes a client out of its session. */
void gateway_session_remove_client(gateway_connection_t *client);

/** @return NULL if the session has no client with this id */
gateway_connection_t *gateway_session_find_client(const gateway_session_t *session, uint32_t client_id);

/**
 * Writes a short, non-secret name for the session into `label` (SESSION_LABEL_SIZE bytes). Session keys are
 * credentials and must not end up in logs.
 */
#define SESSION_LABEL_SIZE 12
void gateway_session_label(const gateway_session_t *session, char *label);

/** Logs every session and its connections when verbose output is enabled. */
void gateway_sessions_log(void);

#endif //ADBCAT_GATEWAY_SESSIONS_H
