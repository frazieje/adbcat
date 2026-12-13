#include "gateway_sessions.h"
#include <stdio.h>
#include <string.h>
#include <event2/event.h>
#include "hashtable.h"
#include "log.h"

/* The hash tables copy their values, so they hold a pointer to the connection rather than the connection. */
typedef struct gateway_connection_ref_t {
    gateway_connection_t *value;
} gateway_connection_ref_t;

/* session key -> the session's server */
static HashTable servers_by_session = HT_INITIALIZER
/* session key -> head of the session's list of clients */
static HashTable clients_by_session = HT_INITIALIZER

void gateway_sessions_init(void) {
    ht_setup(&clients_by_session,
             sizeof(unsigned char[SESSION_KEY_SIZE]),
             sizeof(gateway_connection_ref_t), 0);

    ht_setup(&servers_by_session,
             sizeof(unsigned char[SESSION_KEY_SIZE]),
             sizeof(gateway_connection_ref_t), 0);
}

static gateway_connection_t *lookup(HashTable *table, const unsigned char *session_key) {
    const gateway_connection_ref_t *ref = ht_lookup(table, (unsigned char *)session_key);
    return ref != NULL ? ref->value : NULL;
}

static void store(HashTable *table, gateway_connection_t *conn) {
    gateway_connection_ref_t ref = { .value = conn };
    ht_insert(table, conn->session_key, &ref);
}

static int client_list_contains(const gateway_connection_t *head, const gateway_connection_t *client) {
    for (const gateway_connection_t *curr = head; curr != NULL; curr = curr->next) {
        if (curr->bev == client->bev) {
            return 1;
        }
    }
    return 0;
}

static int add_server(gateway_connection_t *server) {
    gateway_connection_t *session_clients = lookup(&clients_by_session, server->session_key);
    if (session_clients != NULL) {
        // FIXME(#17): this links the server into the session's client list
        server->next = session_clients;
    }
    store(&servers_by_session, server);
    return 1;
}

static int remove_server(gateway_connection_t *server) {
    ht_erase(&servers_by_session, server->session_key);
    return 1;
}

static int add_client(gateway_connection_t *client) {
    gateway_connection_t *session_clients = lookup(&clients_by_session, client->session_key);
    if (session_clients == NULL) {
        log_verbose("adding new client to ht %s\n", client->addr_str);
        store(&clients_by_session, client);
        return 1;
    }
    if (client_list_contains(session_clients, client)) {
        return 0;
    }
    log_verbose("adding new client to ll %s\n", client->addr_str);
    client->prev = NULL;
    client->next = session_clients;
    session_clients->prev = client;
    store(&clients_by_session, client);
    return 1;
}

static int remove_client(gateway_connection_t *client) {
    gateway_connection_t *session_clients = lookup(&clients_by_session, client->session_key);
    if (session_clients == NULL || !client_list_contains(session_clients, client)) {
        return 0;
    }
    if (client->prev != NULL) client->prev->next = client->next;
    if (client->next != NULL) client->next->prev = client->prev;
    if (session_clients == client) session_clients = client->next;
    client->prev = client->next = NULL;

    if (session_clients != NULL) {
        store(&clients_by_session, session_clients);
    } else {
        ht_erase(&clients_by_session, client->session_key);
    }
    return 1;
}

int gateway_sessions_add(gateway_connection_t *conn) {
    if (conn->role == role_client) {
        return add_client(conn);
    }
    if (conn->role == role_server) {
        return add_server(conn);
    }
    return 0;
}

int gateway_sessions_remove(gateway_connection_t *conn) {
    if (conn->role == role_client) {
        return remove_client(conn);
    }
    if (conn->role == role_server) {
        return remove_server(conn);
    }
    return 0;
}

uint32_t gateway_client_id(const gateway_connection_t *client) {
    // FIXME(#16): socket descriptors are reused, so ids are too
    return bufferevent_getfd(client->bev);
}

gateway_connection_t *gateway_sessions_find_server(const unsigned char *session_key) {
    if (session_key_is_empty(session_key)) {
        return NULL;
    }
    return lookup(&servers_by_session, session_key);
}

gateway_connection_t *gateway_sessions_find_client(const unsigned char *session_key, uint32_t client_id) {
    if (session_key_is_empty(session_key)) {
        return NULL;
    }
    gateway_connection_t *curr = lookup(&clients_by_session, session_key);
    while (curr != NULL) {
        if (client_id == gateway_client_id(curr)) {
            return curr;
        }
        curr = curr->next;
    }
    return NULL;
}

void gateway_sessions_resume_clients_of(const gateway_connection_t *server) {
    for (size_t chain = 0; chain < clients_by_session.capacity; ++chain) {
        for (HTNode *node = clients_by_session.nodes[chain]; node; node = node->next) {
            // FIXME(#8): node->value is a gateway_connection_ref_t, not a connection, and this visits
            // every session rather than the clients of `server`
            gateway_connection_t *client = node->value;
            log_verbose("re-enabling client %s for server %s\n", client->addr_str, server->addr_str);
            bufferevent_enable(client->bev, EV_READ);
        }
    }
}

static void print_connection(const gateway_connection_t *conn) {
    char session_key_str[SESSION_KEY_STRING_SIZE];
    session_key_to_str(session_key_str, conn->session_key);
    printf("%s %s %s\n", session_key_str, conn->role == role_server ? "server" : "client", conn->addr_str);
}

void gateway_sessions_print(void) {
    int count = 0;
    printf("\nACTIVE CONNECTIONS\n");
    if (servers_by_session.size == 0 && clients_by_session.size == 0) {
        printf("--no active connections\n");
        return;
    }
    for (size_t chain = 0; chain < servers_by_session.capacity; ++chain) {
        for (HTNode *node = servers_by_session.nodes[chain]; node; node = node->next) {
            const gateway_connection_ref_t *ref = node->value;
            count++;
            print_connection(ref->value);
        }
    }
    for (size_t chain = 0; chain < clients_by_session.capacity; ++chain) {
        for (HTNode *node = clients_by_session.nodes[chain]; node; node = node->next) {
            const gateway_connection_ref_t *ref = node->value;
            for (const gateway_connection_t *client = ref->value; client != NULL; client = client->next) {
                count++;
                print_connection(client);
            }
        }
    }
    printf("Total: %d\n\n", count);
}
