#include <errno.h>
#include <signal.h>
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

#define USAGE \
    "Usage: %s [options] [session key | 'gateway']\n" \
    "\n" \
    "  (no argument)   share the local adb server and print the session key\n" \
    "  session key     connect to a shared adb server\n" \
    "  gateway         run a gateway\n" \
    "\n" \
    "Options:\n" \
    "  -h host   gateway host (default " DEFAULT_GATEWAY_HOST ")\n" \
    "  -u port   gateway port (default " DEFAULT_GATEWAY_PORT ")\n" \
    "  -p port   sharing: port of the adb server to share (default " DEFAULT_ADB_SERVER_PORT ")\n" \
    "            connecting: local port to listen on (default " DEFAULT_LOCAL_LISTEN_PORT ")\n" \
    "            gateway: port to listen on (default: the gateway port)\n" \
    "  -t path   gateway: TLS certificate chain, PEM (default " DEFAULT_GATEWAY_CERT ")\n" \
    "  -k path   gateway: TLS private key, PEM (default " DEFAULT_GATEWAY_KEY ")\n" \
    "  -c        cleartext: no TLS between gateway, server and client\n" \
    "  -v        verbose output\n"

enum adbcat_mode { mode_gateway, mode_client, mode_server };

typedef struct options_t {
    enum adbcat_mode mode;
    char gateway_host[NI_MAXHOST + 1];
    char gateway_port[NI_MAXSERV + 1];
    /* what this is the port of depends on the mode, see resolve_local_port() */
    char local_port[NI_MAXSERV + 1];
    int local_port_given;
    char gateway_cert_path[MAX_FILE_PATH];
    char gateway_key_path[MAX_FILE_PATH];
    unsigned char session_key[SESSION_KEY_SIZE];
    int enable_cleartext;
    int enable_verbose;
} options_t;

static void exit_with_usage(const char *program) {
    fprintf(stderr, USAGE, program);
    exit(EXIT_FAILURE);
}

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
                options->local_port_given = 1;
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
                if (optopt != 0 && strchr("hputk", optopt) != NULL) {
                    fprintf(stderr, "Option -%c needs a value\n", optopt);
                } else {
                    fprintf(stderr, "Unknown option -%c\n", optopt);
                }
                exit_with_usage(argv[0]);
        }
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
        exit_with_usage(argv[0]);
    }

    const char *argument = argv[optind];
    if (strcmp("gateway", argument) == 0) {
        options->mode = mode_gateway;
    } else if (session_key_from_str(argument, options->session_key)) {
        options->mode = mode_client;
    } else {
        fprintf(stderr, "Malformed session key argument\n");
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
static const char *local_port_string(const options_t *options) {
    if (options->local_port_given) {
        return options->local_port;
    }
    switch (options->mode) {
        case mode_server:
            return DEFAULT_ADB_SERVER_PORT;
        case mode_gateway:
            return options->gateway_port;
        default:
            return DEFAULT_LOCAL_LISTEN_PORT;
    }
}

/* @return the port number, or -1 if `str` is not one */
static int parse_port(const char *str) {
    char *end;
    errno = 0;
    const long port = strtol(str, &end, 10);
    if (errno != 0 || end == str || *end != '\0' || port <= 0 || port > 65535) {
        return -1;
    }
    return (int) port;
}

/* Resolves the gateway host and makes sure the gateway can be reached. */
static struct addrinfo *resolve_gateway(const options_t *options) {
    struct addrinfo hints;
    struct addrinfo *candidates;

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int ret = getaddrinfo(options->gateway_host, options->gateway_port, &hints, &candidates);
    if (ret != 0) {
        fprintf(stderr, "Could not resolve gateway host %s: %s\n", options->gateway_host, gai_strerror(ret));
        return NULL;
    }

    struct addrinfo *gateway = find_reachable_address(candidates);
    if (gateway == NULL) {
        fprintf(stderr, "Could not connect to gateway at %s:%s\n", options->gateway_host, options->gateway_port);
    }
    return gateway;
}

static int run_gateway(const options_t *options, int local_port) {
    const gateway_config_t config = {
        .port = local_port,
        .cert_path = options->gateway_cert_path,
        .key_path = options->gateway_key_path,
        .enable_cleartext = options->enable_cleartext
    };
    return start_gateway(&config);
}

static int run_client(const options_t *options, int local_port, const struct addrinfo *gateway_address) {
    const client_config_t config = {
        .local_port = local_port,
        .gateway_host = options->gateway_host,
        .gateway_addr = gateway_address->ai_addr,
        .gateway_addr_len = gateway_address->ai_addrlen,
        .session_key = options->session_key,
        .enable_cleartext = options->enable_cleartext
    };
    return start_client(&config);
}

static int run_server(const options_t *options, int local_port, const struct addrinfo *gateway_address) {
    const server_config_t config = {
        .adb_server_port = local_port,
        .gateway_host = options->gateway_host,
        .gateway_addr = gateway_address->ai_addr,
        .gateway_addr_len = gateway_address->ai_addrlen,
        .enable_cleartext = options->enable_cleartext
    };
    return start_server(&config);
}

int main(int argc, char **argv) {
    /* the session key and the listening address must show up promptly even when output is piped */
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* a peer that resets its connection must not be able to kill the process */
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif

    printf("Starting adbcat v" ADBCAT_VERSION "\n");

    options_t options;
    parse_options(argc, argv, &options);
    log_set_verbose(options.enable_verbose);

    if (parse_port(options.gateway_port) < 0) {
        fprintf(stderr, "Invalid gateway port\n");
        return 1;
    }
    const int local_port = parse_port(local_port_string(&options));
    if (local_port < 0) {
        fprintf(stderr, "Invalid local port\n");
        return 1;
    }

    if (options.mode == mode_gateway) {
        return run_gateway(&options, local_port);
    }

    const struct addrinfo *gateway_address = resolve_gateway(&options);
    if (gateway_address == NULL) {
        return 1;
    }
    return options.mode == mode_client
           ? run_client(&options, local_port, gateway_address)
           : run_server(&options, local_port, gateway_address);
}
