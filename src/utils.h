#ifndef ADBCAT_UTILS_H
#define ADBCAT_UTILS_H

#include <stddef.h>
#include <netdb.h>
#include <netinet/in.h>

#define MIN(x, y) (((x) < (y)) ? (x) : (y))

/* room for a bracketless numeric IPv6 address with scope, ':' and a port */
#define ADDRESS_STRING_SIZE 80

/**
 * Fills `session_key` (SESSION_KEY_SIZE bytes) with random bytes from the system CSPRNG.
 *
 * @return 1 on success, 0 if no randomness is available
 */
int generate_session_key(unsigned char *session_key);

/** Writes `session_key` as hex. `target` holds SESSION_KEY_STRING_SIZE bytes. */
void session_key_to_str(char *target, const unsigned char *session_key);

/**
 * Reads a session key written by session_key_to_str().
 *
 * @return 1 on success, 0 if `str` is not exactly SESSION_KEY_SIZE hex encoded bytes
 */
int session_key_from_str(const char *str, unsigned char *session_key);

/** Writes a numeric "host:port" for `address` into `dest`, which is always NUL terminated. */
void address_to_str(const struct sockaddr *address, int socklen, char *dest, size_t dest_size);

/**
 * Returns the first address in `candidates` that accepts a TCP connection, or NULL if none does. The probe
 * connection is closed again straight away.
 */
struct addrinfo *find_reachable_address(struct addrinfo *candidates);

#endif //ADBCAT_UTILS_H
