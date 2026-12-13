#ifndef ADBCAT_UTILS_H
#define ADBCAT_UTILS_H

#include <stddef.h>
#include <netdb.h>
#include <netinet/in.h>

#define MIN(x, y) (((x) < (y)) ? (x) : (y))

#define ADDRESS_STRING_SIZE (NI_MAXHOST + NI_MAXSERV + 1)

/** Fills `session_key` (SESSION_KEY_SIZE bytes) with random bytes. */
void generate_session_key(unsigned char *session_key);

/** Writes `session_key` as hex. `target` holds SESSION_KEY_STRING_SIZE bytes. */
void session_key_to_str(char *target, const unsigned char *session_key);

/** Writes a numeric "host:port" for `address` into `dest`. */
void address_to_str(struct sockaddr *address, int socklen, char *dest, size_t max_length);

/**
 * Returns the first address in `candidates` that accepts a TCP connection, or NULL if none does. The probe
 * connection is closed again straight away.
 */
struct addrinfo *find_reachable_address(struct addrinfo *candidates);

#endif //ADBCAT_UTILS_H
