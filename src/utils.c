#ifdef __linux__
#include <bsd/stdlib.h>
#endif
#ifdef _WIN32
#define _CRT_RAND_S
#endif
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include "protocol.h"

void generate_session_key(unsigned char *session_key) {
    for (int i = 0; i < SESSION_KEY_SIZE; i++)
    {
#ifdef __linux__
        session_key[i] = arc4random();
#endif
#ifdef __APPLE__
        session_key[i] = arc4random();
#endif
#ifdef _WIN32
        int rand;
        rand_s(&rand);
        session_key[i] = rand;
#endif
    }
}

void session_key_to_str(char *target, const unsigned char *session_key) {
    for (int i = 0; i < SESSION_KEY_SIZE; i++) {
        sprintf(&target[i*2], "%02x", (unsigned int)session_key[i]);
    }
    target[SESSION_KEY_SIZE * 2] = '\0';
}

void address_to_str(struct sockaddr *address, int socklen, char *dest, size_t max_length) {
    char host[NI_MAXHOST + 1];
    char port[NI_MAXSERV + 1];
    char result[NI_MAXHOST + NI_MAXHOST + 1];
    getnameinfo(address, socklen, host, NI_MAXHOST, port, NI_MAXSERV,
                NI_NUMERICHOST | NI_NUMERICSERV);
    sprintf(result, "%s:%s", host, port);

    memcpy(dest, result, MIN(strlen(result) + 1, max_length));
}

struct addrinfo *find_reachable_address(struct addrinfo *candidates) {
    struct addrinfo *candidate;
    for (candidate = candidates; candidate != NULL; candidate = candidate->ai_next) {
        int sock = socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (sock == -1)
            continue;

        int connected = connect(sock, candidate->ai_addr, candidate->ai_addrlen) != -1;
        close(sock);
        if (connected)
            break;
    }
    return candidate;
}
