#ifndef ADBCAT_PROTOCOL_H
#define ADBCAT_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

/*
 * The adbcat wire protocol.
 *
 * Handshake, first bytes on every connection to the gateway:
 *
 *   server -> gateway   MAGIC(8) "SERVER"
 *   gateway -> server   "OK " SESSION_KEY(16)
 *
 *   client -> gateway   MAGIC(8) "CLIENT" SESSION_KEY(16)
 *   (no reply; everything after this is the client's raw adb byte stream)
 *
 * After the handshake the gateway <-> server connection carries frames, one
 * stream per client multiplexed by client id:
 *
 *   TYPE(5) CLIENT_ID(4) LENGTH(8) PAYLOAD(LENGTH)
 *
 *   "FWARD"  payload bytes to or from the given client
 *   "CLOSE"  the given client's connection has ended; LENGTH is 0
 *
 * CLIENT_ID and LENGTH are unsigned little-endian integers.
 *
 * Client ids are chosen by the gateway and are never reused within the lifetime of a gateway process. The
 * gateway sends exactly one CLOSE for every client id it has used with a server, including when the close was
 * requested by the server; after it, no more frames carry that id.
 */

#define SESSION_KEY_SIZE 16
#define SESSION_KEY_STRING_SIZE (SESSION_KEY_SIZE * 2 + 1)

#define HANDSHAKE_MAGIC_SIZE 8
#define HANDSHAKE_ROLE_SIZE 6
#define HANDSHAKE_ROLE_SERVER "SERVER"
#define HANDSHAKE_ROLE_CLIENT "CLIENT"
#define HANDSHAKE_HELLO_SIZE (HANDSHAKE_MAGIC_SIZE + HANDSHAKE_ROLE_SIZE)
#define CLIENT_HELLO_SIZE (HANDSHAKE_HELLO_SIZE + SESSION_KEY_SIZE)
#define SERVER_HELLO_SIZE HANDSHAKE_HELLO_SIZE

#define SESSION_OK_RESPONSE "OK "
#define SESSION_OK_RESPONSE_SIZE 3
#define SESSION_RESPONSE_SIZE (SESSION_OK_RESPONSE_SIZE + SESSION_KEY_SIZE)

#define FRAME_TYPE_FORWARD "FWARD"
#define FRAME_TYPE_CLOSE "CLOSE"
#define FRAME_TYPE_SIZE 5
#define FRAME_CLIENT_ID_SIZE 4
#define FRAME_LENGTH_SIZE 8
#define FRAME_HEADER_SIZE (FRAME_TYPE_SIZE + FRAME_CLIENT_ID_SIZE + FRAME_LENGTH_SIZE)

enum connection_role { role_unknown, role_client, role_server };

enum frame_type { frame_forward, frame_close };

typedef struct frame_header_t {
    enum frame_type type;
    uint32_t client_id;
    uint64_t length;
} frame_header_t;

extern const unsigned char HANDSHAKE_MAGIC[HANDSHAKE_MAGIC_SIZE];

int session_key_is_empty(const unsigned char *session_key);

void session_key_clear(unsigned char *session_key);

/** Writes the hello a server sends to the gateway. `out` holds SERVER_HELLO_SIZE bytes. */
void protocol_write_server_hello(unsigned char *out);

/** Writes the hello a client sends to the gateway. `out` holds CLIENT_HELLO_SIZE bytes. */
void protocol_write_client_hello(unsigned char *out, const unsigned char *session_key);

/** Writes the gateway's answer to a server hello. `out` holds SESSION_RESPONSE_SIZE bytes. */
void protocol_write_session_response(unsigned char *out, const unsigned char *session_key);

/** Writes a frame header. `out` holds FRAME_HEADER_SIZE bytes. */
void protocol_write_frame_header(unsigned char *out, const frame_header_t *header);

/**
 * Checks the fixed part of a hello and reports which role it announces.
 *
 * @param hello HANDSHAKE_HELLO_SIZE bytes
 * @return role_unknown if the role is not recognised
 */
enum connection_role protocol_parse_hello_role(const unsigned char *hello);

int protocol_hello_has_magic(const unsigned char *hello);

/**
 * Reads a frame header. `in` holds FRAME_HEADER_SIZE bytes.
 *
 * @return 1 and sets `out` if the header is well formed, 0 otherwise
 */
int protocol_parse_frame_header(const unsigned char *in, frame_header_t *out);

#endif //ADBCAT_PROTOCOL_H
