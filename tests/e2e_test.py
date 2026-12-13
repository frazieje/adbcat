#!/usr/bin/env python3
"""End-to-end tests for adbcat.

Starts a real gateway, server and client on loopback, with a small TCP echo
service standing in for the adb server, and checks that bytes make it through
the relay in both directions.

Usage:
    ADBCAT_BIN=/path/to/adbcat python3 tests/e2e_test.py [-v]

ADBCAT_BIN defaults to ./adbcat. The TLS tests need the `openssl` command line
tool and are skipped when it is missing.
"""
import hashlib
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ADBCAT_BIN = os.path.abspath(os.environ.get("ADBCAT_BIN", "./adbcat"))
STARTUP_TIMEOUT = 10
# The server checks that the adb server is reachable with one throwaway connection.
PROBE_CONNECTIONS = 1
IO_TIMEOUT = float(os.environ.get("ADBCAT_TEST_TIMEOUT", "20"))


def free_port():
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind(("::", 0))
        return s.getsockname()[1]


def non_loopback_address():
    """An IPv4 address of this machine that is not loopback, if it has one."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # TEST-NET-1; nothing is sent
            address = s.getsockname()[0]
    except OSError:
        return None
    return None if address.startswith("127.") else address


def recv_exact(sock, n):
    chunks = []
    while n > 0:
        chunk = sock.recv(min(n, 1 << 16))
        if not chunk:
            raise EOFError(f"connection closed with {n} bytes outstanding")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


class EchoHandler(socketserver.BaseRequestHandler):
    """Echoes everything back. The literal message b'BYE' makes it close."""

    def handle(self):
        self.server.connections_opened += 1
        try:
            while True:
                data = self.request.recv(1 << 16)
                if not data:
                    break
                if data == b"BYE":
                    break
                self.request.sendall(data)
        except OSError:
            pass
        finally:
            self.server.connections_closed += 1


class EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    connections_opened = 0
    connections_closed = 0


class Process:
    """An adbcat process whose output is collected line by line."""

    def __init__(self, args, env=None):
        self.lines = []
        self._cond = threading.Condition()
        if os.name == "nt":
            # adbcat does not buffer its output on Windows, a pipe will do
            self.proc = subprocess.Popen(
                [ADBCAT_BIN] + args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )
            self._master = self.proc.stdout.fileno()
        else:
            # A pty makes the child's stdout line buffered, so its output shows
            # up as it is printed instead of when the process exits.
            import pty
            master, slave = pty.openpty()
            self.proc = subprocess.Popen(
                [ADBCAT_BIN] + args,
                stdin=subprocess.DEVNULL,
                stdout=slave,
                stderr=slave,
                env=env,
            )
            os.close(slave)
            self._master = master
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        pending = b""
        while True:
            try:
                data = os.read(self._master, 1 << 16)
            except OSError:  # EIO once the child has closed its end
                data = b""
            if not data:
                break
            pending += data
            *complete, pending = pending.split(b"\n")
            with self._cond:
                for line in complete:
                    self.lines.append(line.decode(errors="replace").rstrip("\r"))
                self._cond.notify_all()
        with self._cond:
            if pending:
                self.lines.append(pending.decode(errors="replace"))
            self._cond.notify_all()

    def wait_for_line(self, pattern, timeout=STARTUP_TIMEOUT):
        regex = re.compile(pattern)
        deadline = time.time() + timeout
        seen = 0
        with self._cond:
            while True:
                for line in self.lines[seen:]:
                    match = regex.search(line)
                    if match:
                        return match
                seen = len(self.lines)
                remaining = deadline - time.time()
                if remaining <= 0 or self.proc.poll() is not None:
                    raise TimeoutError(
                        f"no output matching {pattern!r}; got: {self.lines}")
                self._cond.wait(min(remaining, 0.2))

    def alive(self):
        return self.proc.poll() is None

    def wait_for_exit(self, timeout=STARTUP_TIMEOUT):
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"still running; output so far: {self.lines}")

    def output(self):
        self._reader.join(timeout=2)
        return "\n".join(self.lines)

    def stop(self):
        if self.alive():
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self._reader.join(timeout=2)
        try:
            if self.proc.stdout is not None:
                self.proc.stdout.close()
            else:
                os.close(self._master)
        except OSError:
            pass


class Relay:
    """A gateway + server + client + echo service, all on loopback."""

    def __init__(self, cleartext=True, tls_dir=None, gateway_host="localhost"):
        self.gateway_host = gateway_host
        self.cleartext = cleartext
        self.tls_dir = tls_dir
        self.env = dict(os.environ)
        self.common = ["-v"]
        self.gateway_args = []
        if cleartext:
            self.common.append("-c")
        else:
            self.env["SSL_CERT_FILE"] = os.path.join(tls_dir, "ca.pem")
            self.gateway_args = ["-t", os.path.join(tls_dir, "cert.pem"),
                                 "-k", os.path.join(tls_dir, "key.pem")]
        self.processes = []
        self.echo = None
        self.gateway_port = free_port()
        self.client_port = None
        self.session_key = None

    def start_gateway(self):
        self.gateway = self.spawn(
            self.common + self.gateway_args
            + ["-h", "localhost", "-u", str(self.gateway_port), "gateway"])
        self.gateway.wait_for_line(r"Listening on")
        return self.gateway

    def start_echo(self):
        self.echo = EchoServer(("127.0.0.1", 0), EchoHandler)
        threading.Thread(target=self.echo.serve_forever, daemon=True).start()
        return self.echo

    def spawn_server(self):
        return self.spawn(
            self.common + ["-h", self.gateway_host, "-u", str(self.gateway_port),
                           "-p", str(self.echo.server_address[1])])

    def start_server(self):
        self.server = self.spawn(
            self.common + ["-h", self.gateway_host, "-u", str(self.gateway_port),
                           "-p", str(self.echo.server_address[1])])
        match = self.server.wait_for_line(r"shared via adbcat at ([0-9a-f]{32})")
        self.session_key = match.group(1)
        return self.server

    def start_client(self, session_key=None):
        self.client_port = free_port()
        self.client = self.spawn(
            self.common + ["-h", self.gateway_host, "-u", str(self.gateway_port),
                           "-p", str(self.client_port),
                           session_key or self.session_key])
        self.client.wait_for_line(r"Listening on")
        return self.client

    def start(self):
        self.start_gateway()
        self.start_echo()
        self.start_server()
        self.start_client()
        return self

    def spawn(self, args):
        process = Process(args, env=self.env)
        self.processes.append(process)
        return process

    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.client_port),
                                        timeout=IO_TIMEOUT)
        return sock

    def connect_gateway_raw(self):
        return socket.create_connection(("127.0.0.1", self.gateway_port),
                                        timeout=IO_TIMEOUT)

    def stop(self):
        for process in reversed(self.processes):
            process.stop()
        if self.echo:
            self.echo.shutdown()
            self.echo.server_close()

    def dump(self):
        names = ["gateway", "server", "client"]
        out = []
        for i, process in enumerate(self.processes):
            name = names[i] if i < len(names) else f"proc{i}"
            out.append(f"--- {name} (exit={process.proc.poll()}) ---")
            out.extend(process.lines[-60:])
        return "\n".join(out)


def make_tls_material(directory):
    """Create a throwaway CA and a certificate for `localhost` signed by it."""
    def run(*args):
        subprocess.run(args, check=True, cwd=directory,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
        "-subj", "/CN=adbcat test CA")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "key.pem", "-out", "cert.csr", "-subj", "/CN=localhost")
    with open(os.path.join(directory, "ext.cnf"), "w") as f:
        f.write("subjectAltName=DNS:localhost\n")
    run("openssl", "x509", "-req", "-in", "cert.csr", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-CAcreateserial", "-out", "cert.pem",
        "-days", "2", "-extfile", "ext.cnf")


class RelayTestCase(unittest.TestCase):
    cleartext = True
    tls_dir = None

    def setUp(self):
        self.relay = Relay(cleartext=self.cleartext, tls_dir=self.tls_dir)
        self.addCleanup(self.relay.stop)

    def run(self, result=None):
        # The processes' own output is the only way to debug a failure.
        problems_before = len(result.failures) + len(result.errors) if result else 0
        outcome = super().run(result)
        if result and len(result.failures) + len(result.errors) > problems_before:
            relay = getattr(self, "relay", None)
            if relay is not None:
                sys.stderr.write(f"\n===== process output for {self.id()} =====\n"
                                 f"{relay.dump()}\n")
        return outcome

    def roundtrip(self, sock, payload):
        sock.sendall(payload)
        return recv_exact(sock, len(payload))

    def assert_all_alive(self):
        for process in self.relay.processes:
            self.assertTrue(process.alive(), self.relay.dump())


class BasicRelayTests(RelayTestCase):
    def test_single_roundtrip(self):
        self.relay.start()
        with self.relay.connect() as sock:
            self.assertEqual(self.roundtrip(sock, b"host:version"), b"host:version")
        self.assert_all_alive()

    def test_many_messages_on_one_connection(self):
        self.relay.start()
        with self.relay.connect() as sock:
            for i in range(200):
                payload = f"message-{i}".encode() * (i + 1)
                self.assertEqual(self.roundtrip(sock, payload), payload)
        self.assert_all_alive()

    def test_sequential_connections(self):
        # Every adb command is its own TCP connection, so the relay has to
        # survive clients coming and going.
        self.relay.start()
        for i in range(25):
            with self.relay.connect() as sock:
                payload = f"connection-{i}".encode()
                self.assertEqual(self.roundtrip(sock, payload), payload,
                                 self.relay.dump())
        self.assert_all_alive()

    def test_concurrent_connections(self):
        self.relay.start()
        errors = []

        def worker(index):
            try:
                with self.relay.connect() as sock:
                    for round_number in range(20):
                        payload = os.urandom(1000 + index * 37 + round_number)
                        if self.roundtrip(sock, payload) != payload:
                            errors.append(f"worker {index} payload mismatch")
            except Exception as e:  # noqa: BLE001 - report everything
                errors.append(f"worker {index}: {e!r}")

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(IO_TIMEOUT * 2)
        self.assertEqual(errors, [], self.relay.dump())
        self.assert_all_alive()

    def test_large_transfer(self):
        # Big enough to trip the 512K buffer watermarks in every process.
        self.relay.start()
        payload = os.urandom(8 * 1024 * 1024)
        received = hashlib.sha256()
        with self.relay.connect() as sock:
            sender = threading.Thread(target=sock.sendall, args=(payload,))
            sender.start()
            remaining = len(payload)
            while remaining:
                chunk = sock.recv(min(remaining, 1 << 16))
                self.assertTrue(chunk, self.relay.dump())
                received.update(chunk)
                remaining -= len(chunk)
            sender.join(IO_TIMEOUT)
        self.assertEqual(received.hexdigest(), hashlib.sha256(payload).hexdigest())
        self.assert_all_alive()

    def test_client_disconnect_closes_adb_connection(self):
        self.relay.start()
        with self.relay.connect() as sock:
            self.roundtrip(sock, b"hello")
        deadline = time.time() + IO_TIMEOUT
        while time.time() < deadline:
            if self.relay.echo.connections_closed >= 1 + PROBE_CONNECTIONS:
                break
            time.sleep(0.05)
        self.assertEqual(self.relay.echo.connections_opened, 1 + PROBE_CONNECTIONS)
        self.assertEqual(self.relay.echo.connections_closed, 1 + PROBE_CONNECTIONS,
                         self.relay.dump())
        self.assert_all_alive()

    def test_adb_side_close_reaches_client(self):
        self.relay.start()
        with self.relay.connect() as sock:
            self.roundtrip(sock, b"hello")
            sock.sendall(b"BYE")
            self.assertEqual(sock.recv(100), b"", self.relay.dump())
        # and the relay keeps working afterwards
        with self.relay.connect() as sock:
            self.assertEqual(self.roundtrip(sock, b"again"), b"again",
                             self.relay.dump())
        self.assert_all_alive()

    def test_two_clients_share_one_server(self):
        self.relay.start()
        first_port = self.relay.client_port
        self.relay.start_client()
        second_port = self.relay.client_port
        with socket.create_connection(("127.0.0.1", first_port), timeout=IO_TIMEOUT) as a, \
                socket.create_connection(("127.0.0.1", second_port), timeout=IO_TIMEOUT) as b:
            self.assertEqual(self.roundtrip(a, b"from-a"), b"from-a")
            self.assertEqual(self.roundtrip(b, b"from-b"), b"from-b")
            self.assertEqual(self.roundtrip(a, b"from-a-again"), b"from-a-again")
        self.assert_all_alive()

    def test_unknown_session_key_is_refused(self):
        self.relay.start()
        self.relay.start_client(session_key="00112233445566778899aabbccddeeff")
        with self.relay.connect() as sock:
            # The refusal can overtake the request, and a connection closed
            # with a request still on its way is reset rather than ended.
            try:
                sock.sendall(b"host:version")
                answer = sock.recv(100)
            except ConnectionError:
                answer = b""
            self.assertEqual(answer, b"", self.relay.dump())
        self.relay.client.wait_for_line(r"Check the session key")
        self.assert_all_alive()

    def test_slow_reader_gets_everything(self):
        # The receiver dawdles, so every hop has to apply back-pressure
        # instead of buffering without bound or dropping data.
        self.relay.start()
        payload = os.urandom(6 * 1024 * 1024)
        received = hashlib.sha256()
        with self.relay.connect() as sock:
            sender = threading.Thread(target=sock.sendall, args=(payload,))
            sender.start()
            time.sleep(1.5)
            remaining = len(payload)
            while remaining:
                chunk = sock.recv(min(remaining, 1 << 16))
                self.assertTrue(chunk, self.relay.dump())
                received.update(chunk)
                remaining -= len(chunk)
            sender.join(IO_TIMEOUT)
        self.assertEqual(received.hexdigest(), hashlib.sha256(payload).hexdigest())
        self.assert_all_alive()

    def test_stalled_connection_going_away_does_not_block_the_others(self):
        self.relay.start()
        stalled = self.relay.connect()
        # Nobody reads the echo, so this backs up through the whole relay.
        stalled.setblocking(False)
        payload = os.urandom(1 << 16)
        deadline = time.time() + 5
        sent = 0
        while time.time() < deadline and sent < 16 * 1024 * 1024:
            try:
                sent += stalled.send(payload)
            except BlockingIOError:
                time.sleep(0.05)
        stalled.close()
        with self.relay.connect() as sock:
            self.assertEqual(self.roundtrip(sock, b"still here"), b"still here",
                             self.relay.dump())
        self.assert_all_alive()

    def test_client_only_listens_on_loopback(self):
        address = non_loopback_address()
        if address is None:
            self.skipTest("this machine has no non-loopback IPv4 address")
        self.relay.start()
        with self.assertRaises(OSError):
            socket.create_connection((address, self.relay.client_port), timeout=2).close()


class CommandLineTests(unittest.TestCase):
    def run_adbcat(self, *args):
        process = Process(list(args))
        self.addCleanup(process.stop)
        return process

    def test_session_key_must_be_hex(self):
        process = self.run_adbcat("-c", "-h", "localhost", "z" * 32)
        self.assertNotEqual(process.wait_for_exit(), 0)
        self.assertIn("Malformed session key", process.output())

    def test_unknown_option_is_rejected(self):
        process = self.run_adbcat("-x", "gateway")
        self.assertNotEqual(process.wait_for_exit(), 0)
        self.assertIn("Usage:", process.output())

    def test_invalid_port_is_rejected(self):
        process = self.run_adbcat("-c", "-u", "80abc", "gateway")
        self.assertNotEqual(process.wait_for_exit(), 0)
        self.assertIn("Invalid gateway port", process.output())

    def test_gateway_does_not_need_to_resolve_a_gateway_host(self):
        process = self.run_adbcat("-c", "-h", "does-not-exist.invalid",
                                  "-u", str(free_port()), "gateway")
        process.wait_for_line(r"Listening on")
        self.assertTrue(process.alive())

    def test_output_is_not_held_back_when_piped(self):
        proc = subprocess.Popen(
            [ADBCAT_BIN, "-c", "-u", str(free_port()), "gateway"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT)
        try:
            seen = []
            watchdog = threading.Timer(STARTUP_TIMEOUT, proc.kill)
            watchdog.start()
            for line in proc.stdout:
                seen.append(line)
                if b"Listening on" in line:
                    break
            watchdog.cancel()
            self.assertTrue(seen and b"Listening on" in seen[-1], seen)
        finally:
            proc.kill()
            proc.wait()
            proc.stdout.close()


MAGIC = bytes([15, 7, 20, 1, 3, 2, 4, 1])
FRAME_HEADER = struct.Struct("<5sIQ")  # type, client id, payload length (little-endian)


class GatewayProtocolTests(RelayTestCase):
    """Talks to the gateway directly to pin down the bytes on the wire."""

    def setUp(self):
        super().setUp()
        self.relay.start_gateway()

    def open_server(self):
        sock = self.relay.connect_gateway_raw()
        self.addCleanup(sock.close)
        sock.sendall(MAGIC + b"SERVER")
        response = recv_exact(sock, 19)
        self.assertEqual(response[:3], b"OK ")
        return sock, response[3:]

    def open_client(self, session_key, payload=b""):
        sock = self.relay.connect_gateway_raw()
        self.addCleanup(sock.close)
        sock.sendall(MAGIC + b"CLIENT" + session_key + payload)
        return sock

    def read_frame(self, sock):
        frame_type, client_id, length = FRAME_HEADER.unpack(
            recv_exact(sock, FRAME_HEADER.size))
        return frame_type, client_id, recv_exact(sock, length)

    def test_server_is_given_a_random_session_key(self):
        _, first = self.open_server()
        _, second = self.open_server()
        self.assertEqual(len(first), 16)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, bytes(16))

    def test_client_bytes_are_framed_for_the_server(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"hello")
        frame_type, client_id, payload = self.read_frame(server)
        self.assertEqual((frame_type, payload), (b"FWARD", b"hello"))

        server.sendall(FRAME_HEADER.pack(b"FWARD", client_id, 5) + b"world")
        self.assertEqual(recv_exact(client, 5), b"world")
        self.assert_all_alive()

    def test_frames_are_routed_by_client_id(self):
        server, key = self.open_server()
        first = self.open_client(key)
        first.sendall(b"first")
        _, first_id, _ = self.read_frame(server)
        second = self.open_client(key)
        second.sendall(b"second")
        _, second_id, _ = self.read_frame(server)
        self.assertNotEqual(first_id, second_id)

        server.sendall(FRAME_HEADER.pack(b"FWARD", second_id, 3) + b"two"
                       + FRAME_HEADER.pack(b"FWARD", first_id, 3) + b"one")
        self.assertEqual(recv_exact(first, 3), b"one")
        self.assertEqual(recv_exact(second, 3), b"two")

    def test_frame_payload_may_arrive_in_pieces(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"x")
        _, client_id, _ = self.read_frame(server)

        frame = FRAME_HEADER.pack(b"FWARD", client_id, 10) + b"0123456789"
        for i in range(len(frame)):
            server.sendall(frame[i:i + 1])
            time.sleep(0.005)
        self.assertEqual(recv_exact(client, 10), b"0123456789")

    def test_client_disconnect_is_reported_to_the_server(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"hello")
        _, client_id, _ = self.read_frame(server)
        client.close()
        self.assertEqual(self.read_frame(server), (b"CLOSE", client_id, b""))

    def test_server_can_close_a_client(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"hello")
        _, client_id, _ = self.read_frame(server)
        server.sendall(FRAME_HEADER.pack(b"FWARD", client_id, 3) + b"bye"
                       + FRAME_HEADER.pack(b"CLOSE", client_id, 0))
        self.assertEqual(recv_exact(client, 3), b"bye")
        self.assertEqual(client.recv(10), b"")
        self.assert_all_alive()

    def test_gateway_confirms_every_closed_client(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"hello")
        _, client_id, _ = self.read_frame(server)
        server.sendall(FRAME_HEADER.pack(b"CLOSE", client_id, 0))
        self.assertEqual(self.read_frame(server), (b"CLOSE", client_id, b""))
        self.assertEqual(client.recv(10), b"")

    def test_client_ids_are_not_reused(self):
        server, key = self.open_server()
        seen = set()
        for _ in range(5):
            client = self.open_client(key)
            client.sendall(b"x")
            _, client_id, _ = self.read_frame(server)
            client.close()
            self.assertEqual(self.read_frame(server), (b"CLOSE", client_id, b""))
            self.assertNotIn(client_id, seen)
            seen.add(client_id)

    def test_absurd_frame_length_is_harmless(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"x")
        _, client_id, _ = self.read_frame(server)
        server.sendall(FRAME_HEADER.pack(b"FWARD", client_id, 1 << 62) + b"payload")
        self.assertEqual(recv_exact(client, 7), b"payload")
        self.assert_all_alive()

    def test_frames_for_unknown_clients_are_dropped(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"x")
        _, client_id, _ = self.read_frame(server)
        server.sendall(FRAME_HEADER.pack(b"FWARD", client_id + 1000, 6) + b"nobody"
                       + FRAME_HEADER.pack(b"CLOSE", client_id + 1000, 0)
                       + FRAME_HEADER.pack(b"FWARD", client_id, 4) + b"mine")
        self.assertEqual(recv_exact(client, 4), b"mine")
        self.assert_all_alive()

    def test_unknown_session_does_not_stall_the_gateway(self):
        stranger = self.open_client(os.urandom(16), b"is anybody there")
        self.assertEqual(stranger.recv(10), b"")
        # the gateway still serves everybody else
        server, key = self.open_server()
        client = self.open_client(key, b"hello")
        self.assertEqual(self.read_frame(server)[2], b"hello")
        self.assert_all_alive()

    def test_malformed_frame_ends_the_session(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"x")
        self.read_frame(server)
        server.sendall(b"NONSENSE" * 4)
        self.assertEqual(client.recv(10), b"")
        self.assert_all_alive()

    def test_server_disconnect_closes_its_clients(self):
        server, key = self.open_server()
        other_server, other_key = self.open_server()
        client = self.open_client(key)
        bystander = self.open_client(other_key)
        client.sendall(b"x")
        self.read_frame(server)
        bystander.sendall(b"y")
        _, bystander_id, _ = self.read_frame(other_server)
        server.close()
        self.assertEqual(client.recv(10), b"")
        # a client of another session is not affected
        other_server.sendall(FRAME_HEADER.pack(b"FWARD", bystander_id, 2) + b"ok")
        self.assertEqual(recv_exact(bystander, 2), b"ok")

    def test_session_key_cannot_be_joined_after_its_server_left(self):
        server, key = self.open_server()
        server.close()
        time.sleep(0.2)
        client = self.open_client(key, b"hello")
        self.assertEqual(client.recv(10), b"")

    def test_stalled_client_leaving_unblocks_its_session(self):
        server, key = self.open_server()
        stalled = self.open_client(key)
        stalled.sendall(b"x")
        _, stalled_id, _ = self.read_frame(server)
        reader = self.open_client(key)
        reader.sendall(b"y")
        _, reader_id, _ = self.read_frame(server)

        # Far more than the gateway is willing to buffer for a client that
        # does not read, so the gateway stops reading from the server.
        blob = bytes(8 * 1024 * 1024)

        def send_flood():
            data = (FRAME_HEADER.pack(b"FWARD", stalled_id, len(blob)) + blob
                    + FRAME_HEADER.pack(b"FWARD", reader_id, 4) + b"done")
            # In pieces: Windows accepts a single send of any size at once
            # and only makes the next one wait.
            for start in range(0, len(data), 65536):
                server.sendall(data[start:start + 65536])

        flood = threading.Thread(target=send_flood, daemon=True)
        flood.start()
        time.sleep(1)
        self.assertTrue(flood.is_alive(), "the gateway buffered 8MB for a stalled client")
        stalled.close()
        self.assertEqual(recv_exact(reader, 4), b"done")
        flood.join(IO_TIMEOUT)
        self.assert_all_alive()

    def test_client_reset_during_transfer(self):
        server, key = self.open_server()
        client = self.open_client(key)
        client.sendall(b"x")
        _, client_id, _ = self.read_frame(server)
        blob = bytes(1024 * 1024)
        server.sendall(FRAME_HEADER.pack(b"FWARD", client_id, len(blob)) + blob)
        # SO_LINGER 0 turns close() into a TCP reset
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        self.assertEqual(self.read_frame(server), (b"CLOSE", client_id, b""))
        self.assert_all_alive()

    def test_silent_connection_is_dropped(self):
        sock = self.relay.connect_gateway_raw()
        self.addCleanup(sock.close)
        started = time.time()
        self.assertEqual(sock.recv(10), b"")
        self.assertLess(time.time() - started, 15)

    def test_bad_magic_is_rejected(self):
        sock = self.relay.connect_gateway_raw()
        self.addCleanup(sock.close)
        sock.sendall(b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(sock.recv(10), b"")
        self.assert_all_alive()


class ServerProtocolTests(RelayTestCase):
    """Runs the server against a scripted gateway."""

    def setUp(self):
        super().setUp()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.listener.close)
        self.listener.settimeout(IO_TIMEOUT)
        self.relay.gateway_host = "127.0.0.1"
        self.relay.gateway_port = self.listener.getsockname()[1]
        self.relay.start_echo()
        self.server = self.relay.spawn_server()

    def accept_server(self):
        # the server probes the gateway with a throwaway connection first
        while True:
            conn, _ = self.listener.accept()
            conn.settimeout(IO_TIMEOUT)
            hello = conn.recv(14)
            if hello:
                break
            conn.close()
        self.addCleanup(conn.close)
        self.assertEqual(hello, MAGIC + b"SERVER")
        conn.sendall(b"OK " + bytes(range(1, 17)))
        self.server.wait_for_line("shared via adbcat at 0102030405060708090a0b0c0d0e0f10")
        return conn

    def read_frame(self, sock):
        frame_type, client_id, length = FRAME_HEADER.unpack(
            recv_exact(sock, FRAME_HEADER.size))
        return frame_type, client_id, recv_exact(sock, length)

    def test_frames_reach_the_adb_server_and_back(self):
        gateway = self.accept_server()
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 7, 5) + b"hello")
        self.assertEqual(self.read_frame(gateway), (b"FWARD", 7, b"hello"))

    def test_header_may_arrive_in_pieces(self):
        gateway = self.accept_server()
        frame = FRAME_HEADER.pack(b"FWARD", 7, 5) + b"hello"
        for i in range(len(frame)):
            gateway.sendall(frame[i:i + 1])
            time.sleep(0.005)
        echoed = b""
        while len(echoed) < 5:
            frame_type, client_id, payload = self.read_frame(gateway)
            self.assertEqual((frame_type, client_id), (b"FWARD", 7))
            echoed += payload
        self.assertEqual(echoed, b"hello")

    def test_close_frame_keeps_the_stream_in_sync(self):
        gateway = self.accept_server()
        for client_id in (1, 2, 3):
            gateway.sendall(FRAME_HEADER.pack(b"FWARD", client_id, 2) + b"hi"
                            + FRAME_HEADER.pack(b"CLOSE", client_id, 0))
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 4, 4) + b"last")
        frames = []
        while (b"FWARD", 4, b"last") not in frames:
            frames.append(self.read_frame(gateway))
        self.assertTrue(self.server.alive(), self.relay.dump())

    def test_adb_side_close_is_reported_once_and_late_frames_are_dropped(self):
        gateway = self.accept_server()
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 7, 3) + b"BYE")
        self.assertEqual(self.read_frame(gateway), (b"CLOSE", 7, b""))
        # frames that were already on their way must not open a new adb connection
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 7, 4) + b"late")
        gateway.sendall(FRAME_HEADER.pack(b"CLOSE", 7, 0))
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 8, 4) + b"next")
        self.assertEqual(self.read_frame(gateway), (b"FWARD", 8, b"next"))
        self.assertEqual(self.relay.echo.connections_opened, 2 + PROBE_CONNECTIONS)

    def test_absurd_frame_length_is_harmless(self):
        gateway = self.accept_server()
        gateway.sendall(FRAME_HEADER.pack(b"FWARD", 7, 1 << 62) + b"payload")
        self.assertEqual(self.read_frame(gateway), (b"FWARD", 7, b"payload"))

    def test_malformed_frame_stops_the_server(self):
        gateway = self.accept_server()
        gateway.sendall(b"NONSENSE" * 4)
        self.assertNotEqual(self.server.wait_for_exit(), 0)
        self.assertIn("malformed frame", self.server.output())

    def test_gateway_disconnect_stops_the_server(self):
        gateway = self.accept_server()
        gateway.close()
        self.assertNotEqual(self.server.wait_for_exit(), 0)
        self.assertIn("Lost the connection to the gateway", self.server.output())

    def test_not_a_gateway(self):
        while True:
            conn, _ = self.listener.accept()
            conn.settimeout(IO_TIMEOUT)
            if conn.recv(14):
                break
            conn.close()
        self.addCleanup(conn.close)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        self.assertNotEqual(self.server.wait_for_exit(), 0)
        self.assertIn("Unexpected response from the gateway", self.server.output())


class ClientProtocolTests(RelayTestCase):
    """Runs the client against a scripted gateway."""

    SESSION_KEY = bytes(range(16, 32))

    def setUp(self):
        super().setUp()
        self.listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.addCleanup(self.listener.close)
        self.listener.settimeout(IO_TIMEOUT)
        self.relay.gateway_host = "127.0.0.1"
        self.relay.gateway_port = self.listener.getsockname()[1]
        self.relay.start_client(session_key=self.SESSION_KEY.hex())
        # the client probes the gateway with a throwaway connection first
        probe, _ = self.listener.accept()
        probe.close()

    def test_hello_always_precedes_data(self):
        # Data written the instant the local connection is up must not
        # overtake the hello on the gateway connection.
        for i in range(40):
            payload = f"payload-{i}".encode()
            with self.relay.connect() as local:
                local.sendall(payload)
                conn, _ = self.listener.accept()
                with conn:
                    conn.settimeout(IO_TIMEOUT)
                    self.assertEqual(recv_exact(conn, 30 + len(payload)),
                                     MAGIC + b"CLIENT" + self.SESSION_KEY + payload,
                                     self.relay.dump())

    def test_gateway_bytes_reach_the_local_connection(self):
        with self.relay.connect() as local:
            conn, _ = self.listener.accept()
            with conn:
                conn.settimeout(IO_TIMEOUT)
                recv_exact(conn, 30)
                conn.sendall(b"from the far side")
                self.assertEqual(recv_exact(local, 17), b"from the far side")

    def test_gateway_close_closes_the_local_connection_after_delivering(self):
        with self.relay.connect() as local:
            conn, _ = self.listener.accept()
            conn.settimeout(IO_TIMEOUT)
            recv_exact(conn, 30)
            blob = os.urandom(2 * 1024 * 1024)
            conn.sendall(blob)
            conn.close()
            self.assertEqual(recv_exact(local, len(blob)), blob)
            self.assertEqual(local.recv(10), b"")
        self.assert_all_alive()

    def test_local_close_closes_the_gateway_connection_after_delivering(self):
        local = self.relay.connect()
        conn, _ = self.listener.accept()
        with conn:
            conn.settimeout(IO_TIMEOUT)
            blob = os.urandom(2 * 1024 * 1024)
            local.sendall(blob)
            local.close()
            self.assertEqual(recv_exact(conn, 30 + len(blob))[30:], blob)
            self.assertEqual(conn.recv(10), b"")
        self.assert_all_alive()


class TlsRelayTests(RelayTestCase):
    cleartext = False

    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("openssl command line tool not available")
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tls_dir = cls._tmp.name
        make_tls_material(cls.tls_dir)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_roundtrip_over_tls(self):
        self.relay.start()
        with self.relay.connect() as sock:
            self.assertEqual(self.roundtrip(sock, b"host:version"), b"host:version",
                             self.relay.dump())
        self.assert_all_alive()

    def test_sequential_connections_over_tls(self):
        self.relay.start()
        for i in range(10):
            with self.relay.connect() as sock:
                payload = f"connection-{i}".encode()
                self.assertEqual(self.roundtrip(sock, payload), payload,
                                 self.relay.dump())
        self.assert_all_alive()

    def test_large_transfer_over_tls(self):
        self.relay.start()
        payload = os.urandom(4 * 1024 * 1024)
        received = hashlib.sha256()
        with self.relay.connect() as sock:
            sender = threading.Thread(target=sock.sendall, args=(payload,))
            sender.start()
            remaining = len(payload)
            while remaining:
                chunk = sock.recv(min(remaining, 1 << 16))
                self.assertTrue(chunk, self.relay.dump())
                received.update(chunk)
                remaining -= len(chunk)
            sender.join(IO_TIMEOUT)
        self.assertEqual(received.hexdigest(), hashlib.sha256(payload).hexdigest())
        self.assert_all_alive()

    def test_certificate_for_another_name_is_refused(self):
        # The test certificate is valid for "localhost" only.
        self.relay.gateway_host = "127.0.0.1"
        self.relay.start_gateway()
        self.relay.start_echo()
        server = self.relay.spawn_server()
        self.assertNotEqual(server.wait_for_exit(), 0)
        self.assertRegex(server.output(), r"(?i)certificate verify failed")

    def test_untrusted_certificate_is_refused(self):
        self.relay.env["SSL_CERT_FILE"] = os.devnull
        self.relay.env["SSL_CERT_DIR"] = self.tls_dir
        self.relay.start_gateway()
        self.relay.start_echo()
        server = self.relay.spawn_server()
        self.assertNotEqual(server.wait_for_exit(), 0)
        self.assertRegex(server.output(), r"(?i)certificate verify failed")

    def test_cleartext_peer_is_refused_by_a_tls_gateway(self):
        self.relay.start_gateway()
        with self.relay.connect_gateway_raw() as sock:
            sock.sendall(MAGIC + b"SERVER")
            try:
                self.assertEqual(sock.recv(100).find(b"OK "), -1)
            except ConnectionError:
                pass
        self.assert_all_alive()


if __name__ == "__main__":
    unittest.main()
