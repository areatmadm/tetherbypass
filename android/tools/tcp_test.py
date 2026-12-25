#!/usr/bin/env python3
"""SOCKS5 CONNECT protocol test against a proxy running on this machine (standard library only).

    python3 tools/tcp_test.py --proxy 127.0.0.1:12080

It starts throw-away TCP servers on 127.0.0.1 / ::1 and reaches them through the proxy, so it
checks the proxy itself rather than the internet: reply codes, all three address types,
half-close in both directions, payload integrity, concurrency and teardown on abort.
"""
import argparse
import hashlib
import os
import socket
import struct
import sys
import threading
import time

results = []
reverse_seen = {}
abort_seen = {}
PATTERN = hashlib.sha256(b"tetherbypass").digest() * 4096  # 128 KiB


def check(name, ok, detail=""):
    results.append((name, ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, (" - " + detail) if detail else ""))


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed after %d of %d bytes" % (len(data), n))
        data += chunk
    return data


def read_all(sock):
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def serve(conn):
    """First byte selects the behaviour of the test server."""
    try:
        mode = conn.recv(1)
        if mode == b"H":      # hash everything until the client's FIN, then answer
            h = hashlib.sha256()
            n = 0
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                h.update(chunk)
                n += len(chunk)
            conn.sendall(("%d %s" % (n, h.hexdigest())).encode())
        elif mode == b"R":    # send, FIN, then keep reading what the client says afterwards
            token = recv_exact(conn, 8)
            conn.sendall(PATTERN)
            conn.shutdown(socket.SHUT_WR)
            reverse_seen[token] = read_all(conn)
        elif mode == b"A":    # report when the connection goes away
            token = recv_exact(conn, 8)
            conn.settimeout(5)
            try:
                gone = conn.recv(1) == b""
            except socket.timeout:
                gone = False
            except OSError:
                gone = True
            abort_seen[token] = gone
        elif mode == b"X":    # reset the connection right away
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    finally:
        conn.close()


def start_server(family, addr):
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((addr, 0))
    srv.listen(512)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def greet(proxy, methods=b"\x00"):
    s = socket.create_connection(proxy, timeout=20)
    s.sendall(b"\x05" + bytes([len(methods)]) + methods)
    return s, recv_exact(s, 2)


def request(proxy, cmd, atyp_and_addr, port):
    """Returns (socket, REP)."""
    s, hello = greet(proxy)
    if hello != b"\x05\x00":
        raise RuntimeError("no-auth refused: %r" % hello)
    s.sendall(b"\x05" + bytes([cmd]) + b"\x00" + atyp_and_addr + struct.pack("!H", port))
    ver, rep, _rsv, atyp = recv_exact(s, 4)
    if ver != 5:
        raise RuntimeError("bad reply version %d" % ver)
    recv_exact(s, {1: 4, 4: 16}[atyp] + 2)
    return s, rep


def v4(addr):
    return b"\x01" + socket.inet_aton(addr)


def v6(addr):
    return b"\x04" + socket.inet_pton(socket.AF_INET6, addr)


def domain(name):
    return b"\x03" + bytes([len(name)]) + name.encode()


def hash_exchange(proxy, addr, port, payload):
    s, rep = request(proxy, 1, addr, port)
    if rep != 0:
        s.close()
        return False, "REP=%d" % rep
    s.sendall(b"H" + payload)
    s.shutdown(socket.SHUT_WR)             # half-close: the server only answers after our FIN
    answer = read_all(s).decode()
    s.close()
    want = "%d %s" % (len(payload), hashlib.sha256(payload).hexdigest())
    return answer == want, "%d bytes up, server saw %s" % (len(payload), answer.split(" ")[0] or "nothing")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proxy", default="127.0.0.1:1080")
    ap.add_argument("--blackhole", default="10.255.255.1:81",
                    help="address that silently drops SYNs, for the connect-timeout check ('' to skip)")
    args = ap.parse_args()
    phost, _, pport = args.proxy.rpartition(":")
    proxy = (phost, int(pport))

    srv4 = start_server(socket.AF_INET, "127.0.0.1")
    port4 = srv4.getsockname()[1]
    try:
        srv6 = start_server(socket.AF_INET6, "::1")
        port6 = srv6.getsockname()[1]
    except OSError:
        srv6 = None

    # --- negotiation and reply codes
    s, hello = greet(proxy, b"\x02")
    check("only username/password offered -> method 0xFF", hello == b"\x05\xff", hello.hex())
    s.close()

    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    s, rep = request(proxy, 1, v4("127.0.0.1"), closed_port)
    check("CONNECT to a closed port -> REP 5 (connection refused)", rep == 5, "REP=%d" % rep)
    s.close()

    s, rep = request(proxy, 2, v4("127.0.0.1"), port4)
    check("BIND -> REP 7 (command not supported)", rep == 7, "REP=%d" % rep)
    s.close()

    s, hello = greet(proxy)
    s.sendall(b"\x05\x01\x00\x09" + bytes(6))
    reply = recv_exact(s, 10)
    check("unknown ATYP -> REP 8", reply[1] == 8, "REP=%d" % reply[1])
    s.close()

    s, rep = request(proxy, 1, domain("no-such-host.invalid"), 80)
    check("unresolvable name -> REP 4 (host unreachable)", rep == 4, "REP=%d" % rep)
    s.close()

    if args.blackhole:
        bh, _, bp = args.blackhole.rpartition(":")
        t0 = time.time()
        s, rep = request(proxy, 1, v4(bh), int(bp))
        took = time.time() - t0
        check("unanswered SYN -> failure reply after the 10 s connect timeout",
              rep in (3, 4) and took < 12, "REP=%d after %.1f s" % (rep, took))
        s.close()

    # --- data path, each address type, with half-close client -> server
    big = os.urandom(3 * 1024 * 1024 + 123)
    ok, detail = hash_exchange(proxy, v4("127.0.0.1"), port4, big)
    check("ATYP IPv4: 3 MiB up, FIN propagated, answer received after half-close", ok, detail)
    ok, detail = hash_exchange(proxy, domain("localhost"), port4, os.urandom(70000))
    check("ATYP domain (localhost)", ok, detail)
    if srv6:
        ok, detail = hash_exchange(proxy, v6("::1"), port6, os.urandom(70000))
        check("ATYP IPv6 ([::1])", ok, detail)
    else:
        print("SKIP  ATYP IPv6 - no ::1 on this machine")

    # --- half-close server -> client: server FINs first, client keeps talking
    token = os.urandom(8)
    s, rep = request(proxy, 1, v4("127.0.0.1"), port4)
    s.sendall(b"R" + token)
    got = read_all(s)                       # returns at the server's FIN
    late = os.urandom(50000)
    s.sendall(late)                         # our direction must still be open
    s.close()
    deadline = time.time() + 3
    while token not in reverse_seen and time.time() < deadline:
        time.sleep(0.02)
    check("server FIN reaches client, client can still send afterwards",
          got == PATTERN and reverse_seen.get(token) == late,
          "down %d bytes, late upload seen %d bytes" % (len(got), len(reverse_seen.get(token, b""))))

    # --- concurrency
    n = 200
    outcome = [False] * n

    def one(i):
        try:
            outcome[i] = hash_exchange(proxy, v4("127.0.0.1"), port4, os.urandom(65536 + i))[0]
        except Exception:
            outcome[i] = False

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    check("%d concurrent tunnels" % n, all(outcome), "%d ok" % sum(outcome))

    # --- teardown: client disappears with a RST, the proxy must drop the server side
    token = os.urandom(8)
    s, rep = request(proxy, 1, v4("127.0.0.1"), port4)
    s.sendall(b"A" + token)
    time.sleep(0.3)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()
    deadline = time.time() + 4
    while token not in abort_seen and time.time() < deadline:
        time.sleep(0.02)
    check("client reset -> proxy closes the outbound side", abort_seen.get(token) is True,
          "server saw close: %s" % abort_seen.get(token))

    # --- teardown: server resets, the client side must be closed too
    s, rep = request(proxy, 1, v4("127.0.0.1"), port4)
    s.sendall(b"X")
    s.settimeout(4)
    try:
        gone = s.recv(1) == b""
    except socket.timeout:
        gone = False
    except OSError:
        gone = True
    check("server reset -> proxy closes the client side", gone)
    s.close()

    failed = [name for name, ok in results if not ok]
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
