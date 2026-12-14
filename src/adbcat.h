#ifndef ADBCAT_ADBCAT_H
#define ADBCAT_ADBCAT_H

#define ADBCAT_VERSION "0.4"

#define DEFAULT_GATEWAY_PORT "42821"
#define DEFAULT_GATEWAY_HOST "adbcat.frazieje.com"
#define DEFAULT_GATEWAY_CERT "fullchain.pem"
#define DEFAULT_GATEWAY_KEY "key.pem"
#define DEFAULT_LOCAL_LISTEN_PORT "5038"
#define DEFAULT_ADB_SERVER_PORT "5037"

#define MAX_FILE_PATH 2048

/* How much may queue up for one connection before its source stops being read. */
#define MAX_INPUT_BUFFER_SIZE (512*1024)
#define MAX_OUTPUT_BUFFER_SIZE (512*1024)

/*
 * How long a connection may go without accepting any of the data queued for it before it is dropped. One
 * connection that stops reading holds up everything that shares a relay with it, so this cannot be unlimited.
 */
#define WRITE_STALL_TIMEOUT_SECONDS 120

#endif //ADBCAT_ADBCAT_H
