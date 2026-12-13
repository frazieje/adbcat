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
import pty
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import unittest

ADBCAT_BIN = os.path.abspath(os.environ.get("ADBCAT_BIN", "./adbcat"))
STARTUP_TIMEOUT = 10
IO_TIMEOUT = float(os.environ.get("ADBCAT_TEST_TIMEOUT", "20"))


def free_port():
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.bind(("::", 0))
        return s.getsockname()[1]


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
        # A pty makes the child's stdout line buffered, so its output shows up
        # as it is printed instead of when the process exits.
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
            os.close(self._master)
        except OSError:
            pass


class Relay:
    """A gateway + server + client + echo service, all on loopback."""

    def __init__(self, cleartext=True, tls_dir=None):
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

    def start_server(self):
        self.server = self.spawn(
            self.common + ["-h", "localhost", "-u", str(self.gateway_port),
                           "-p", str(self.echo.server_address[1])])
        match = self.server.wait_for_line(r"shared via adbcat at ([0-9a-f]{32})")
        self.session_key = match.group(1)
        return self.server

    def start_client(self, session_key=None):
        self.client_port = free_port()
        self.client = self.spawn(
            self.common + ["-h", "localhost", "-u", str(self.gateway_port),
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

    @unittest.expectedFailure  # issue #12: the server exits after a client disconnects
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

    @unittest.expectedFailure  # issue #12: the server exits after a client disconnects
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
            if self.relay.echo.connections_closed >= 1:
                break
            time.sleep(0.05)
        self.assertEqual(self.relay.echo.connections_closed, 1, self.relay.dump())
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


MAGIC = bytes([15, 7, 20, 1, 3, 2, 4, 1])
FRAME_HEADER = struct.Struct("=5sIQ")  # type, client id, payload length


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

    def test_bad_magic_is_rejected(self):
        sock = self.relay.connect_gateway_raw()
        self.addCleanup(sock.close)
        sock.sendall(b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(sock.recv(10), b"")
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

    @unittest.expectedFailure  # issue #12: the server exits after a client disconnects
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


if __name__ == "__main__":
    unittest.main()
