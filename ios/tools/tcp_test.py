#!/usr/bin/env python3
"""SOCKS5 TCP protocol tests for TetherBypass (stdlib only; everything stays on this machine).

Usage: tcp_test.py [--proxy 127.0.0.1:11080]

Covers: method negotiation, failure REP codes (closed port, bad command, bad ATYP, unknown
host), IPv4 / IPv6 / domain ATYP, byte-split handshakes, data sent right behind the request,
half-close in both directions, many parallel sessions, abrupt client disconnect.
"""
import argparse
import hashlib
import os
import socket
import struct
import sys
import threading
import time

FAILED = []
PROXY = ("127.0.0.1", 11080)


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""), flush=True)
    if not ok:
        FAILED.append(name)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError(f"closed after {len(data)}/{n} bytes")
        data += chunk
    return data


def recv_all(sock):
    out = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return out
        out += chunk


def address(host, port):
    try:
        return b"\x01" + socket.inet_pton(socket.AF_INET, host) + struct.pack("!H", port)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
    except OSError:
        name = host.encode()
        return b"\x03" + bytes([len(name)]) + name + struct.pack("!H", port)


def negotiate(methods=b"\x00"):
    sock = socket.create_connection(PROXY, timeout=15)
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    return sock, recv_exact(sock, 2)


def read_reply(sock):
    head = recv_exact(sock, 4)
    atyp = head[3]
    if atyp == 1:
        recv_exact(sock, 6)
    elif atyp == 4:
        recv_exact(sock, 18)
    elif atyp == 3:
        recv_exact(sock, recv_exact(sock, 1)[0] + 2)
    return head[1]


def connect(host, port, command=1):
    sock, chosen = negotiate()
    assert chosen == b"\x05\x00", chosen
    sock.sendall(b"\x05" + bytes([command]) + b"\x00" + address(host, port))
    return sock, read_reply(sock)


# --- local helper servers -------------------------------------------------------------------

def serve(handler, family=socket.AF_INET):
    listener = socket.socket(family, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
    listener.listen(256)

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return listener, listener.getsockname()[1]


def digest_after_eof(conn):
    """Reads until the client half-closes, then answers with length + sha256 and closes."""
    with conn:
        data = recv_all(conn)
        conn.sendall(f"{len(data)} {hashlib.sha256(data).hexdigest()}".encode())


def echo(conn):
    with conn:
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                conn.sendall(chunk)
        except OSError:
            return  # the abrupt-disconnect test resets connections on purpose


def send_then_wait_for_eof(conn):
    """Server speaks first and half-closes; then expects the client's data and EOF."""
    with conn:
        conn.sendall(b"server-first")
        conn.shutdown(socket.SHUT_WR)
        data = recv_all(conn)
        SERVER_SAW.append(data)


SERVER_SAW = []


def closed_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


# --- tests ----------------------------------------------------------------------------------

def test_negotiation():
    sock, chosen = negotiate(b"\x02\x01")  # only user/pass + GSSAPI offered
    closed = sock.recv(16) == b""
    check("no acceptable auth method → 05 FF and close", chosen == b"\x05\xff" and closed, chosen.hex())
    sock.close()
    sock, chosen = negotiate(b"\x02\x00")
    check("no-auth chosen when offered among others", chosen == b"\x05\x00", chosen.hex())
    sock.close()


def test_failures():
    start = time.time()
    sock, rep = connect("127.0.0.1", closed_port())
    elapsed = time.time() - start
    check("CONNECT to closed port → REP 05 (connection refused)", rep == 5, f"REP={rep} in {elapsed:.2f}s")
    check("connection closed after failure reply", sock.recv(16) == b"")
    sock.close()

    sock, rep = connect("127.0.0.1", 80, command=2)
    check("BIND → REP 07 (command not supported)", rep == 7, f"REP={rep}")
    sock.close()

    sock, chosen = negotiate()
    sock.sendall(b"\x05\x01\x00\x09" + bytes(6))
    rep = read_reply(sock)
    check("unknown ATYP → REP 08 (address type not supported)", rep == 8, f"REP={rep}")
    sock.close()

    start = time.time()
    sock, rep = connect("no-such-host.invalid", 80)
    check("unresolvable name → REP 04 (host unreachable)", rep == 4,
          f"REP={rep} in {time.time() - start:.2f}s")
    sock.close()


def test_timeout():
    """192.0.2.1 (TEST-NET-1) is never routed: the connect must be given up after ~10 s."""
    start = time.time()
    sock, rep = connect("192.0.2.1", 81)
    elapsed = time.time() - start
    check("CONNECT to a black-holed address fails within the 10 s timeout",
          rep in (3, 4) and elapsed < 13, f"REP={rep} after {elapsed:.1f}s")
    sock.close()


def test_atyps(echo_port, echo6_port):
    for label, host, port in (("IPv4", "127.0.0.1", echo_port),
                              ("domain", "localhost", echo_port),
                              ("IPv6", "::1", echo6_port)):
        try:
            sock, rep = connect(host, port)
            ok = rep == 0
            if ok:
                sock.sendall(b"ping-" + label.encode())
                ok = recv_exact(sock, 5 + len(label)) == b"ping-" + label.encode()
            check(f"CONNECT with {label} ATYP relays data", ok, f"REP={rep}")
            sock.close()
        except Exception as error:  # noqa: BLE001
            check(f"CONNECT with {label} ATYP relays data", False, repr(error))


def test_split_handshake(echo_port):
    sock = socket.create_connection(PROXY, timeout=10)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for byte in b"\x05\x01\x00":
        sock.sendall(bytes([byte]))
        time.sleep(0.02)
    ok = recv_exact(sock, 2) == b"\x05\x00"
    for byte in b"\x05\x01\x00" + address("127.0.0.1", echo_port):
        sock.sendall(bytes([byte]))
        time.sleep(0.02)
    ok = ok and read_reply(sock) == 0
    sock.sendall(b"split")
    check("handshake delivered one byte at a time", ok and recv_exact(sock, 5) == b"split")
    sock.close()


def test_early_data(echo_port):
    sock = socket.create_connection(PROXY, timeout=10)
    # Greeting, request and payload in a single write, before any reply was read.
    sock.sendall(b"\x05\x01\x00" + b"\x05\x01\x00" + address("127.0.0.1", echo_port) + b"early-bytes")
    ok = recv_exact(sock, 2) == b"\x05\x00" and read_reply(sock) == 0
    check("payload sent right behind the request is forwarded",
          ok and recv_exact(sock, 11) == b"early-bytes")
    sock.close()


def test_half_close(digest_port, first_port):
    payload = os.urandom(3 * 1024 * 1024 + 123)
    sock, rep = connect("127.0.0.1", digest_port)
    sock.sendall(payload)
    sock.shutdown(socket.SHUT_WR)  # FIN must reach the server, reply must still come back
    answer = recv_all(sock).decode()
    expected = f"{len(payload)} {hashlib.sha256(payload).hexdigest()}"
    check("client half-close: FIN forwarded, 3 MiB upload intact, reply received after FIN",
          rep == 0 and answer == expected, f"server saw {answer.split(' ')[0] if answer else 'nothing'} bytes")
    sock.close()

    sock, rep = connect("127.0.0.1", first_port)
    greeting = recv_all(sock)  # returns only once the server's FIN came through
    sock.sendall(b"client-after-server-fin")
    sock.shutdown(socket.SHUT_WR)
    deadline = time.time() + 3
    while not SERVER_SAW and time.time() < deadline:
        time.sleep(0.02)
    check("server half-close: FIN forwarded, client can still send afterwards",
          greeting == b"server-first" and SERVER_SAW[:1] == [b"client-after-server-fin"],
          f"client got {greeting!r}, server got {SERVER_SAW[:1]!r}")
    sock.close()


def test_parallel(echo_port, count=100):
    # Kept below 128: NWListener's accept backlog is fixed at 128 (kern.ipc.somaxconn) and
    # the kernel resets what does not fit. `--burst` measures that separately.
    results = []
    lock = threading.Lock()

    def worker(index):
        try:
            sock, rep = connect("127.0.0.1", echo_port)
            payload = os.urandom(20000 + index)
            sock.sendall(payload)
            ok = rep == 0 and recv_exact(sock, len(payload)) == payload
            sock.close()
        except Exception:  # noqa: BLE001
            ok = False
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
    start = time.time()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    detail = f"{sum(results)}/{count} ok in {time.time() - start:.2f}s"
    if count > 128:
        print(f"[INFO] {count} simultaneous connects (above the listen backlog of 128): {detail}")
        return
    check(f"{count} parallel CONNECT sessions echo ~20 KB each",
          len(results) == count and all(results), detail)


def test_abrupt(echo_port):
    """Clients that vanish mid-handshake or mid-relay must not wedge the proxy."""
    for _ in range(50):
        sock = socket.create_connection(PROXY, timeout=5)
        sock.sendall(b"\x05\x01")
        sock.close()
    for _ in range(50):
        sock, _ = connect("127.0.0.1", echo_port)
        sock.sendall(b"x" * 1000)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()  # RST
    sock, rep = connect("127.0.0.1", echo_port)
    sock.sendall(b"alive")
    check("proxy healthy after 100 aborted clients", rep == 0 and recv_exact(sock, 5) == b"alive")
    sock.close()


def main():
    global PROXY
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", default="127.0.0.1:11080")
    parser.add_argument("--burst", type=int, default=0,
                        help="only: N simultaneous connects, informational (try 200, 500)")
    args = parser.parse_args()
    host, _, port = args.proxy.rpartition(":")
    PROXY = (host, int(port))

    _, echo_port = serve(echo)
    if args.burst:
        for _ in range(5):
            test_parallel(echo_port, args.burst)
            time.sleep(0.3)
        return
    _, echo6_port = serve(echo, socket.AF_INET6)
    _, digest_port = serve(digest_after_eof)
    _, first_port = serve(send_then_wait_for_eof)

    tests = [
        test_negotiation,
        test_failures,
        lambda: test_atyps(echo_port, echo6_port),
        lambda: test_split_handshake(echo_port),
        lambda: test_early_data(echo_port),
        lambda: test_half_close(digest_port, first_port),
        lambda: test_parallel(echo_port),
        lambda: test_abrupt(echo_port),
        test_timeout,
    ]
    for test in tests:
        try:
            test()
        except Exception as error:  # noqa: BLE001
            check(getattr(test, "__name__", "test"), False, f"{type(error).__name__}: {error}")
    print(f"\nTCP: {'ALL PASSED' if not FAILED else 'FAILED: ' + ', '.join(FAILED)}")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
