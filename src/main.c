#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include "adbcat.h"
#include "client.h"
#include "gateway.h"
#include "log.h"
#include "protocol.h"
#include "server.h"
#include "utils.h"

#define USAGE "Usage: %s [-h gateway host] [-u gateway port] [-t gateway cert path (PEM)] [-k gateway key path (PEM)] [-p local port] [session key | 'gateway']\n"

enum adbcat_mode { mode_gateway, mode_client, mode_server };

typedef struct options_t {
    enum adbcat_mode mode;
    char gateway_host[NI_MAXHOST + 1];
    char gateway_port[NI_MAXSERV + 1];
    /* what this is the port of depends on the mode, see resolve_local_port() */
    char local_port[NI_MAXSERV + 1];
    char gateway_cert_path[MAX_FILE_PATH];
    char gateway_key_path[MAX_FILE_PATH];
    unsigned char session_key[SESSION_KEY_SIZE];
    int enable_cleartext;
    int enable_verbose;
} options_t;

static void set_string_option(char *dest, size_t max_length, const char *value, const char *description) {
    if (strlen(value) > max_length) {
        fprintf(stderr, "%s too long\n", description);
        exit(EXIT_FAILURE);
    }
    strcpy(dest, value);
}

static void parse_flags(int argc, char **argv, options_t *options) {
    int opt;
    opterr = 0;
    while ((opt = getopt(argc, argv, "h:p:u:t:k:vc")) != -1) {
        switch (opt) {
            case 'h':
                set_string_option(options->gateway_host, NI_MAXHOST, optarg, "gateway hostname");
                break;
            case 'p':
                set_string_option(options->local_port, NI_MAXSERV, optarg, "local port");
                break;
            case 'u':
                set_string_option(options->gateway_port, NI_MAXSERV, optarg, "gateway port");
                break;
            case 't':
                set_string_option(options->gateway_cert_path, MAX_FILE_PATH - 1, optarg, "gateway cert path");
                break;
            case 'k':
                set_string_option(options->gateway_key_path, MAX_FILE_PATH - 1, optarg, "gateway key path");
                break;
            case 'v':
                options->enable_verbose = 1;
                break;
            case 'c':
                options->enable_cleartext = 1;
                break;
            default: /* '?' */
                break;
        }
    }
}

static void parse_session_key(const char *hex, unsigned char *session_key) {
    for (int i = 0; i < SESSION_KEY_SIZE; i++) {
        sscanf(&hex[i * 2], "%2hhx", &session_key[i]); // NOLINT(*-err34-c)
    }
}

/* The mode is chosen by the positional argument: none shares (server), 'gateway', or a session key to join. */
static void parse_mode(int argc, char **argv, options_t *options) {
    const int remaining = argc - optind;
    if (remaining == 0) {
        options->mode = mode_server;
        return;
    }
    if (remaining != 1) {
        fprintf(stderr, USAGE, argv[0]);
        exit(EXIT_FAILURE);
    }

    const char *argument = argv[optind];
    if (strcmp("gateway", argument) == 0) {
        options->mode = mode_gateway;
    } else if (strlen(argument) == SESSION_KEY_SIZE * 2) {
        options->mode = mode_client;
        parse_session_key(argument, options->session_key);
    } else {
        fprintf(stderr, "Malformed session key argument");
        exit(EXIT_FAILURE);
    }
}

static void parse_options(int argc, char **argv, options_t *options) {
    memset(options, 0, sizeof(options_t));
    strcpy(options->gateway_host, DEFAULT_GATEWAY_HOST);
    strcpy(options->gateway_port, DEFAULT_GATEWAY_PORT);
    strcpy(options->local_port, DEFAULT_LOCAL_LISTEN_PORT);
    strcpy(options->gateway_cert_path, DEFAULT_GATEWAY_CERT);
    strcpy(options->gateway_key_path, DEFAULT_GATEWAY_KEY);

    parse_flags(argc, argv, options);
    parse_mode(argc, argv, options);
}

/*
 * -p means something different in every mode, and so does leaving it out:
 *   client   the port to listen on for adb commands
 *   server   the port of the adb server to share, 5037 by default
 *   gateway  the port to listen on, the gateway port (-u) by default
 */
static long resolve_local_port(const options_t *options, long local_port, long gateway_port) {
    if (strcmp(options->local_port, DEFAULT_LOCAL_LISTEN_PORT) != 0) {
        return local_port;
    }
    switch (options->mode) {
        case mode_server:
            return strtol(DEFAULT_ADB_SERVER_PORT, NULL, 10);
        case mode_gateway:
            return gateway_port;
        default:
            return local_port;
    }
}

static int is_valid_port(long port) {
    return port > 0 && port <= 65535;
}

/* Resolves the gateway host. Clients and servers also make sure the gateway can be reached. */
static struct addrinfo *resolve_gateway(const options_t *options) {
    struct addrinfo hints;
    struct addrinfo *candidates;

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int ret = getaddrinfo(options->gateway_host, options->gateway_port, &hints, &candidates);
    if (ret != 0) {
        fprintf(stderr, "Error in getaddrinfo: %s\n", gai_strerror(ret));
        return NULL;
    }
    if (options->mode == mode_gateway) {
        return candidates;
    }

    struct addrinfo *gateway = find_reachable_address(candidates);
    if (gateway == NULL) {
        fprintf(stderr, "Could not connect to gateway at %s:%s\n", options->gateway_host, options->gateway_port);
    }
    return gateway;
}

int main(int argc, char **argv) {
    printf("Starting adbcat v" ADBCAT_VERSION "\n");

    options_t options;
    parse_options(argc, argv, &options);
    log_set_verbose(options.enable_verbose);

    long local_port = strtol(options.local_port, NULL, 10);
    const long gateway_port = strtol(options.gateway_port, NULL, 10);
    if (!is_valid_port(local_port)) {
        fprintf(stderr, "Invalid local port\n");
        return 1;
    }
    if (!is_valid_port(gateway_port)) {
        fprintf(stderr, "Invalid gateway port\n");
        return 1;
    }
    local_port = resolve_local_port(&options, local_port, gateway_port);

    struct addrinfo *gateway_address = resolve_gateway(&options);
    if (gateway_address == NULL) {
        return 1;
    }

    switch (options.mode) {
        case mode_gateway: {
            const gateway_config_t config = {
                .port = (int) local_port,
                .cert_path = options.gateway_cert_path,
                .key_path = options.gateway_key_path,
                .enable_cleartext = options.enable_cleartext
            };
            return start_gateway(&config);
        }
        case mode_client: {
            const client_config_t config = {
                .local_port = (int) local_port,
                .gateway_addr = gateway_address->ai_addr,
                .gateway_addr_len = gateway_address->ai_addrlen,
                .session_key = options.session_key,
                .enable_cleartext = options.enable_cleartext
            };
            return start_client(&config);
        }
        case mode_server: {
            const server_config_t config = {
                .adb_server_port = (int) local_port,
                .gateway_addr = gateway_address->ai_addr,
                .gateway_addr_len = gateway_address->ai_addrlen,
                .enable_cleartext = options.enable_cleartext
            };
            return start_server(&config);
        }
        default:
            return EXIT_FAILURE;
    }
}
