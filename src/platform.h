#ifndef ADBCAT_PLATFORM_H
#define ADBCAT_PLATFORM_H

/*
 * The few places where Windows and POSIX differ. Windows is supported with MinGW-w64 (MSYS2), which brings
 * getopt() and getcwd(); MSVC is not supported.
 */

#include <stddef.h>
#include <event2/util.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define SOCKET_SHUTDOWN_WRITE SD_SEND
#else
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#define SOCKET_SHUTDOWN_WRITE SHUT_WR
#endif

/* EVUTIL_INVALID_SOCKET is unsigned on Windows while evutil_socket_t is signed there */
#define NO_SOCKET ((evutil_socket_t) -1)

/* "no limit" for platform_raise_descriptor_limit() */
#define PLATFORM_NO_DESCRIPTOR_LIMIT ((size_t) -1)

/**
 * Process-wide setup that has to happen before anything else: the socket library on Windows, SIGPIPE
 * elsewhere, and stdout buffering.
 *
 * @return 1 on success, 0 on failure
 */
int platform_init(void);

/**
 * Raises the number of sockets the process may have open as far as the system allows.
 *
 * @return the resulting limit, PLATFORM_NO_DESCRIPTOR_LIMIT if there is none, or 0 if it is unknown
 */
size_t platform_raise_descriptor_limit(void);

#endif //ADBCAT_PLATFORM_H
