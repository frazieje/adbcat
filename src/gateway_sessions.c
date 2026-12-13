#include "gateway_sessions.h"
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include "hashtable.h"
#include "log.h"

#define KEY_GENERATION_ATTEMPTS 4

/* session key -> gateway_session_t * */
static HashTable sessions = HT_INITIALIZER

/*
 * Client ids only ever go up, so that a frame which is still in flight when its client disconnects can never
 * be mistaken for one that belongs to a later client.
 */
static uint32_t next_client_id = 1;

/*
 * Session keys are secrets that clients present to the gateway. Comparing them in constant time keeps the
 * time a lookup takes from telling a guesser how much of a key was right.
 */
static int compare_session_keys(void *first, void *second, size_t size) {
    return CRYPTO_memcmp(first, second, size);
}

int gateway_sessions_init(void) {
    if (ht_setup(&sessions, SESSION_KEY_SIZE, sizeof(gateway_session_t *), 0) != HT_SUCCESS) {
        return 0;
    }
    sessions.compare = compare_session_keys;
    return 1;
}

gateway_session_t *gateway_session_find(const unsigned char *session_key) {
    gateway_session_t **entry = ht_lookup(&sessions, (void *) session_key);
    return entry != NULL ? *entry : NULL;
}

gateway_session_t *gateway_session_open(gateway_connection_t *server) {
    gateway_session_t *session = calloc(1, sizeof(gateway_session_t));
    if (session == NULL) {
        return NULL;
    }

    int have_key = 0;
    for (int attempt = 0; attempt < KEY_GENERATION_ATTEMPTS && !have_key; attempt++) {
        have_key = generate_session_key(session->key)
                   && !session_key_is_empty(session->key)
                   && gateway_session_find(session->key) == NULL;
    }
    if (!have_key || ht_insert(&sessions, session->key, &session) == HT_ERROR) {
        free(session);
        return NULL;
    }

    session->server = server;
    server->session = session;
    return session;
}

void gateway_session_close(gateway_session_t *session) {
    ht_erase(&sessions, session->key);
    if (session->server != NULL) {
        session->server->session = NULL;
    }
    free(session);
}

gateway_connection_t *gateway_session_find_client(const gateway_session_t *session, uint32_t client_id) {
    for (gateway_connection_t *client = session->clients; client != NULL; client = client->next) {
        if (client->client_id == client_id) {
            return client;
        }
    }
    return NULL;
}

int gateway_session_add_client(gateway_session_t *session, gateway_connection_t *client) {
    if (session->client_count >= MAX_CLIENTS_PER_SESSION) {
        return 0;
    }
    /* only matters once the counter has wrapped around */
    while (gateway_session_find_client(session, next_client_id) != NULL) {
        next_client_id++;
    }
    client->client_id = next_client_id++;
    client->session = session;
    client->prev = NULL;
    client->next = session->clients;
    if (session->clients != NULL) {
        session->clients->prev = client;
    }
    session->clients = client;
    session->client_count++;
    return 1;
}

void gateway_session_remove_client(gateway_connection_t *client) {
    gateway_session_t *session = client->session;
    if (session == NULL) {
        return;
    }
    if (client->prev != NULL) {
        client->prev->next = client->next;
    } else {
        session->clients = client->next;
    }
    if (client->next != NULL) {
        client->next->prev = client->prev;
    }
    client->prev = client->next = NULL;
    client->session = NULL;
    session->client_count--;
}

void gateway_session_label(const gateway_session_t *session, char *label) {
    char key_str[SESSION_KEY_STRING_SIZE];
    session_key_to_str(key_str, session->key);
    memcpy(label, key_str, 8);
    memcpy(&label[8], "...", 4);
}

void gateway_sessions_log(void) {
    log_verbose("%zu active session(s)\n", sessions.size);
    for (size_t chain = 0; chain < sessions.capacity; ++chain) {
        for (HTNode *node = sessions.nodes[chain]; node; node = node->next) {
            const gateway_session_t *session = *(gateway_session_t **) node->value;
            char label[SESSION_LABEL_SIZE];
            gateway_session_label(session, label);
            log_verbose("  %s server %s, %zu client(s)\n", label, session->server->addr_str, session->client_count);
            for (const gateway_connection_t *client = session->clients; client != NULL; client = client->next) {
                log_verbose("    client %u %s\n", client->client_id, client->addr_str);
            }
        }
    }
}
