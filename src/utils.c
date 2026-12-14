#include "utils.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <event2/util.h>
#include <openssl/rand.h>
#include "protocol.h"

int generate_session_key(unsigned char *session_key) {
    return RAND_bytes(session_key, SESSION_KEY_SIZE) == 1;
}

void session_key_to_str(char *target, const unsigned char *session_key) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < SESSION_KEY_SIZE; i++) {
        target[i * 2] = digits[session_key[i] >> 4];
        target[i * 2 + 1] = digits[session_key[i] & 0x0f];
    }
    target[SESSION_KEY_SIZE * 2] = '\0';
}

static int hex_digit_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int session_key_from_str(const char *str, unsigned char *session_key) {
    if (strlen(str) != SESSION_KEY_SIZE * 2) {
        return 0;
    }
    for (int i = 0; i < SESSION_KEY_SIZE; i++) {
        const int high = hex_digit_value(str[i * 2]);
        const int low = hex_digit_value(str[i * 2 + 1]);
        if (high < 0 || low < 0) {
            return 0;
        }
        session_key[i] = (unsigned char) (high << 4 | low);
    }
    return 1;
}

void address_to_str(const struct sockaddr *address, int socklen, char *dest, size_t dest_size) {
    char host[NI_MAXHOST];
    char port[NI_MAXSERV];
    if (getnameinfo(address, (socklen_t) socklen, host, sizeof(host), port, sizeof(port),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        snprintf(dest, dest_size, "unknown");
        return;
    }
    snprintf(dest, dest_size, "%s:%s", host, port);
}

struct addrinfo *find_reachable_address(struct addrinfo *candidates) {
    struct addrinfo *candidate;
    for (candidate = candidates; candidate != NULL; candidate = candidate->ai_next) {
        evutil_socket_t sock = socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (sock == EVUTIL_INVALID_SOCKET)
            continue;

        int connected = connect(sock, candidate->ai_addr, candidate->ai_addrlen) == 0;
        evutil_closesocket(sock);
        if (connected)
            break;
    }
    return candidate;
}
