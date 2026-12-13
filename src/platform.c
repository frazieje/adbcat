#include "platform.h"
#include <stdio.h>

#ifdef _WIN32

int platform_init(void) {
    /* Windows has no line buffering: _IOLBF there means fully buffered */
    setvbuf(stdout, NULL, _IONBF, 0);

    WSADATA wsa_data;
    return WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0;
}

size_t platform_raise_descriptor_limit(void) {
    /* sockets are handles, not descriptors, and are not subject to a per-process table size */
    return PLATFORM_NO_DESCRIPTOR_LIMIT;
}

#else

#include <signal.h>
#include <sys/resource.h>

int platform_init(void) {
    /* the session key and the listening address must show up promptly even when output is piped */
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* a peer that resets its connection must not be able to kill the process */
    signal(SIGPIPE, SIG_IGN);
    return 1;
}

size_t platform_raise_descriptor_limit(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        return 0;
    }
    if (limit.rlim_cur < limit.rlim_max) {
        limit.rlim_cur = limit.rlim_max;
        /* may be refused (macOS does not accept an unlimited hard limit); the re-read tells */
        setrlimit(RLIMIT_NOFILE, &limit);
        if (getrlimit(RLIMIT_NOFILE, &limit) != 0) {
            return 0;
        }
    }
    return limit.rlim_cur == RLIM_INFINITY ? PLATFORM_NO_DESCRIPTOR_LIMIT : (size_t) limit.rlim_cur;
}

#endif
