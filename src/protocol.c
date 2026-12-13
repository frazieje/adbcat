#include "protocol.h"
#include <string.h>

const unsigned char HANDSHAKE_MAGIC[HANDSHAKE_MAGIC_SIZE] = { 15, 7, 20, 1, 3, 2, 4, 1 };

static const unsigned char EMPTY_SESSION_KEY[SESSION_KEY_SIZE];

int session_key_is_empty(const unsigned char *session_key) {
    return memcmp(session_key, EMPTY_SESSION_KEY, SESSION_KEY_SIZE) == 0;
}

void session_key_clear(unsigned char *session_key) {
    memset(session_key, 0, SESSION_KEY_SIZE);
}

static void write_hello(unsigned char *out, const char *role) {
    memcpy(out, HANDSHAKE_MAGIC, HANDSHAKE_MAGIC_SIZE);
    memcpy(&out[HANDSHAKE_MAGIC_SIZE], role, HANDSHAKE_ROLE_SIZE);
}

void protocol_write_server_hello(unsigned char *out) {
    write_hello(out, HANDSHAKE_ROLE_SERVER);
}

void protocol_write_client_hello(unsigned char *out, const unsigned char *session_key) {
    write_hello(out, HANDSHAKE_ROLE_CLIENT);
    memcpy(&out[HANDSHAKE_HELLO_SIZE], session_key, SESSION_KEY_SIZE);
}

void protocol_write_session_response(unsigned char *out, const unsigned char *session_key) {
    memcpy(out, SESSION_OK_RESPONSE, SESSION_OK_RESPONSE_SIZE);
    memcpy(&out[SESSION_OK_RESPONSE_SIZE], session_key, SESSION_KEY_SIZE);
}

static void write_le(unsigned char *out, uint64_t value, size_t size) {
    for (size_t i = 0; i < size; i++) {
        out[i] = (unsigned char) (value >> (8 * i));
    }
}

static uint64_t read_le(const unsigned char *in, size_t size) {
    uint64_t value = 0;
    for (size_t i = 0; i < size; i++) {
        value |= (uint64_t) in[i] << (8 * i);
    }
    return value;
}

void protocol_write_frame_header(unsigned char *out, const frame_header_t *header) {
    const char *type = header->type == frame_close ? FRAME_TYPE_CLOSE : FRAME_TYPE_FORWARD;
    memcpy(out, type, FRAME_TYPE_SIZE);
    write_le(&out[FRAME_TYPE_SIZE], header->client_id, FRAME_CLIENT_ID_SIZE);
    write_le(&out[FRAME_TYPE_SIZE + FRAME_CLIENT_ID_SIZE], header->length, FRAME_LENGTH_SIZE);
}

int protocol_parse_frame_header(const unsigned char *in, frame_header_t *out) {
    if (memcmp(in, FRAME_TYPE_CLOSE, FRAME_TYPE_SIZE) == 0) {
        out->type = frame_close;
    } else if (memcmp(in, FRAME_TYPE_FORWARD, FRAME_TYPE_SIZE) == 0) {
        out->type = frame_forward;
    } else {
        return 0;
    }
    out->client_id = (uint32_t) read_le(&in[FRAME_TYPE_SIZE], FRAME_CLIENT_ID_SIZE);
    out->length = read_le(&in[FRAME_TYPE_SIZE + FRAME_CLIENT_ID_SIZE], FRAME_LENGTH_SIZE);
    /* a close frame carries no payload */
    return out->type != frame_close || out->length == 0;
}

int protocol_hello_has_magic(const unsigned char *hello) {
    return memcmp(hello, HANDSHAKE_MAGIC, HANDSHAKE_MAGIC_SIZE) == 0;
}

enum connection_role protocol_parse_hello_role(const unsigned char *hello) {
    const unsigned char *role = &hello[HANDSHAKE_MAGIC_SIZE];
    if (memcmp(role, HANDSHAKE_ROLE_CLIENT, HANDSHAKE_ROLE_SIZE) == 0) {
        return role_client;
    }
    if (memcmp(role, HANDSHAKE_ROLE_SERVER, HANDSHAKE_ROLE_SIZE) == 0) {
        return role_server;
    }
    return role_unknown;
}
