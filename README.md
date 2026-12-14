# adbcat
Securely bridge ADB clients &amp; servers across networks

## Why?

Have you ever been working with a remote developer or QA engineer, and needed to access their locally-connected 
ADB devices? adbcat is a cross-platform command-line tool that allows you to do just that. adbcat works across the internet and requires basically
zero setup.

## Basics

From the machine where you have adb devices connected, start sharing with adbcat:
```shell
$ adbcat
```
You'll see output something like:
```shell
$ adbcat
Starting adbcat v0.1
Running in server mode
Connected to gateway at adbcat.frazieje.com
adbcat sharing local adb server at 91a8544851cadb10869f61b069bd409a
```
Then from a remote machine where you want to access the devices, start a client and provide the sharing key:
```shell
$ adbcat 91a8544851cadb10869f61b069bd409a
```
You'll see output something like:
```shell
$ adbcat 91a8544851cadb10869f61b069bd409a
Starting adbcat v0.1
Running in client mode
Connected to gateway at adbcat.frazieje.com
adbcat sharing local adb commands to 91a8544851cadb10869f61b069bd409a
```
Now you can execute adb commands on the remote machine:
```shell
$ adb devices
List of devices attached
9A251F38298E9	device
```

The client listens on `127.0.0.1:5038` by default, so that it does not get in the way of an adb server running
on the same machine. Point adb at it with `adb -P 5038 devices`, or start the client with `-p 5037` if nothing
else is using that port.

## How does it work?

adbcat works by relaying data between the sharing (server) machine and the remote (client) machine through an adbcat
gateway. The adbcat gateway manages connections from clients and servers and forwards data between them as necessary.

You can start an adbcat gateway on your own server with:
```shell
$ adbcat gateway
```
You'll see output something like:
```shell
$ adbcat gateway
Starting adbcat v0.1
Running in gateway mode
```

## The adbcat gateway
By default, adb clients and servers try to access a gateway at `adbcat.frazieje.com`, but if you want 
to use your own gateway server, just make sure it's available online and use the `-h` option when starting the client
and server pieces. For example:
On your gateway machine, let's say it's hosted at adbcat.example.com:
```shell
$ adbcat gateway
```
On your sharing (server) machine:
```shell
$ adbcat -h adbcat.example.com
Starting adbcat v0.1
Running in server mode
Connected to gateway at adbcat.example.com
adbcat sharing local adb server at 91a8544851cadb10869f61b069bd409a
```
And on your client machine:
```shell
$ adbcat -h adbcat.example.com 91a8544851cadb10869f61b069bd409a
Starting adbcat v0.1
Running in client mode
Connected to gateway at adbcat.example.com
adbcat sharing local adb commands to 91a8544851cadb10869f61b069bd409a
```

## Security

- The session key is the only credential: anyone who has it can use the shared adb server for as long as the
  sharing side is running. Send it over a channel you trust. A new key is issued every time sharing starts.
- Servers and clients talk to the gateway over TLS 1.3 and check that its certificate is valid for the host
  name given with `-h`. `-c` turns TLS off on all three and is only meant for testing.
- The gateway relays the adb stream and can read it. Only use a gateway you trust.
- The client only listens on the loopback interface. Anything that can connect to that port is talking to the
  remote adb server.

## Building

adbcat needs CMake, pkg-config, libevent (with OpenSSL support) and OpenSSL.

```shell
# Debian / Ubuntu
$ sudo apt-get install cmake pkg-config libevent-dev libssl-dev
# macOS
$ brew install cmake pkg-config libevent

$ cmake -B build && cmake --build build
```

adbcat has to be linked against the same OpenSSL that libevent was built with; mixing two versions crashes on
the first TLS connection. With Homebrew, where OpenSSL is not on the default search path, point CMake at the one
libevent uses (`brew deps libevent` names it):

```shell
$ cmake -B build -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@4)"
```

On Windows, build with MinGW-w64 from an [MSYS2](https://www.msys2.org) UCRT64 shell (MSVC is not supported):

```shell
$ pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,libevent,openssl}
$ cmake -B build -G Ninja && cmake --build build
```

`build/adbcat.exe` needs the libevent and OpenSSL DLLs from `/ucrt64/bin` next to it, or on `PATH`, to run
outside that shell. It trusts the certificates in the Windows certificate store.

## Testing

The end-to-end tests start a real gateway, server and client on loopback, with an echo service standing in for
the adb server:

```shell
$ ADBCAT_BIN=build/adbcat python3 tests/e2e_test.py
```

## Source layout

| File | What it does |
| --- | --- |
| `src/main.c` | command line parsing, picks the mode |
| `src/platform.c` | what differs between Windows and POSIX systems |
| `src/gateway.c` | gateway: handshake, relaying frames between servers and clients, connection teardown |
| `src/gateway_sessions.c` | gateway: which servers and clients are connected under which session key |
| `src/server.c` | server: one gateway connection, fanned out to one adb server connection per remote client |
| `src/client.c` | client: local listener, one gateway connection per local adb connection |
| `src/protocol.c` | the wire format shared by all three (documented in `src/protocol.h`) |
| `src/tls.c` | TLS contexts and TLS-or-cleartext connections |
| `src/log.c` | verbose (`-v`) logging |
| `src/hashtable.c` | vendored hash table |
