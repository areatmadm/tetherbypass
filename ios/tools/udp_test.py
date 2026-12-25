#!/usr/bin/env python3
"""SOCKS5 UDP ASSOCIATE tests for TetherBypass (stdlib only).

Usage: udp_test.py [--proxy 127.0.0.1:11080] [--no-internet | --internet-only] [--many] [--idle N]

Internet tests (real DNS through the relay):
  1. one association, one DNS query to 1.1.1.1:53, answer checked
  2. one association, several queries interleaved to 1.1.1.1:53 and 8.8.8.8:53
  3. domain-name ATYP destination (dns.google:53)
  4. association that declares its UDP source port in the request
Local tests (UDP echo servers on this machine, reached through the relay):
  5. two local destinations, payload sizes up to 1400 bytes, 400 datagrams, content checked
  6. FRAG != 0 is dropped, garbage header is dropped
  7. datagrams after the TCP control connection closed get no answer
  8. datagrams from a socket with no association at all get no answer
"""
import argparse
import os
import random
import socket
import struct
import sys
import threading
import time

FAILED = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""), flush=True)
    if not ok:
        FAILED.append(name)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("proxy closed the control connection")
        data += chunk
    return data


def read_reply(sock):
    ver, rep, _, atyp = recv_exact(sock, 4)
    if atyp == 1:
        addr = socket.inet_ntop(socket.AF_INET, recv_exact(sock, 4))
    elif atyp == 4:
        addr = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
    elif atyp == 3:
        addr = recv_exact(sock, recv_exact(sock, 1)[0]).decode()
    else:
        raise ValueError(f"bad ATYP {atyp} in reply")
    port = struct.unpack("!H", recv_exact(sock, 2))[0]
    return ver, rep, addr, port


class Association:
    """A real UDP ASSOCIATE: TCP control connection + local UDP socket."""

    def __init__(self, proxy, declare_port=False):
        self.proxy = proxy
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("0.0.0.0", 0))
        self.udp.settimeout(3)
        self.ctrl = socket.create_connection(proxy, timeout=5)
        self.ctrl.sendall(b"\x05\x01\x00")
        assert recv_exact(self.ctrl, 2) == b"\x05\x00", "method negotiation failed"
        port = self.udp.getsockname()[1] if declare_port else 0
        self.ctrl.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack("!H", port))
        ver, rep, addr, bport = read_reply(self.ctrl)
        assert ver == 5 and rep == 0, f"UDP ASSOCIATE refused: REP={rep}"
        self.bound = (addr, bport)
        # 0.0.0.0 / :: means "same host as the proxy".
        relay_host = proxy[0] if addr in ("0.0.0.0", "::") else addr
        self.relay = (relay_host, bport)

    @staticmethod
    def header(host, port):
        try:
            return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
        except OSError:
            name = host.encode()
            return b"\x00\x00\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port)

    def send(self, host, port, payload, frag=0):
        head = bytearray(self.header(host, port))
        head[2] = frag
        self.udp.sendto(bytes(head) + payload, self.relay)

    def recv(self, timeout=3.0):
        """Returns (host, port, payload) with the SOCKS5 UDP header stripped."""
        self.udp.settimeout(timeout)
        data, _ = self.udp.recvfrom(65535)
        assert data[0:3] == b"\x00\x00\x00", f"bad RSV/FRAG {data[0:3]!r}"
        atyp = data[3]
        if atyp == 1:
            host, off = socket.inet_ntoa(data[4:8]), 8
        elif atyp == 4:
            host, off = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
        elif atyp == 3:
            n = data[4]
            host, off = data[5:5 + n].decode(), 5 + n
        else:
            raise ValueError(f"bad ATYP {atyp}")
        port = struct.unpack("!H", data[off:off + 2])[0]
        return host, port, data[off + 2:]

    def close(self):
        self.ctrl.close()
        self.udp.close()


def dns_query(name, txid):
    q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack("!HH", 1, 1)  # A, IN


def dns_ok(reply, txid):
    """(ok, detail): matching ID, QR set, RCODE 0, at least one answer."""
    if len(reply) < 12:
        return False, "short reply"
    rid, flags, _, ancount = struct.unpack("!HHHH", reply[:8])
    ok = rid == txid and flags & 0x8000 and (flags & 0x000F) == 0 and ancount >= 1
    return bool(ok), f"id={'ok' if rid == txid else 'MISMATCH'} rcode={flags & 0xF} answers={ancount}"


def internet_tests(proxy):
    # 1. single query
    a = Association(proxy)
    print(f"      relay endpoint from BND.ADDR:BND.PORT = {a.bound[0]}:{a.bound[1]}")
    check("ASSOCIATE reply carries a concrete BND.ADDR and the UDP port",
          a.bound[0] not in ("0.0.0.0", "::") and a.bound[1] == proxy[1], f"{a.bound}")
    txid = random.randrange(1, 65535)
    a.send("1.1.1.1", 53, dns_query("example.com", txid))
    try:
        host, port, payload = a.recv()
        ok, detail = dns_ok(payload, txid)
        check("DNS A example.com via 1.1.1.1:53", ok and (host, port) == ("1.1.1.1", 53),
              f"from {host}:{port} {detail}")
    except socket.timeout:
        check("DNS A example.com via 1.1.1.1:53", False, "timeout")

    # 2. several queries, two destinations, same association
    names = ["example.com", "apple.com", "wikipedia.org", "cloudflare.com", "github.com", "python.org"]
    pending = {}
    for i, name in enumerate(names):
        for server in ("1.1.1.1", "8.8.8.8"):
            txid = 1000 + i * 2 + (server == "8.8.8.8")
            pending[txid] = server
            a.send(server, 53, dns_query(name, txid))
    good = {"1.1.1.1": 0, "8.8.8.8": 0}
    wrong_source = 0
    deadline = time.time() + 5
    while pending and time.time() < deadline:
        try:
            host, port, payload = a.recv(timeout=max(0.1, deadline - time.time()))
        except socket.timeout:
            break
        txid = struct.unpack("!H", payload[:2])[0]
        expected = pending.pop(txid, None)
        if expected is None:
            continue
        if host != expected or port != 53:
            wrong_source += 1
        elif dns_ok(payload, txid)[0]:
            good[host] += 1
    check("12 queries to two destinations on one association",
          good["1.1.1.1"] == len(names) and good["8.8.8.8"] == len(names) and wrong_source == 0,
          f"1.1.1.1 {good['1.1.1.1']}/{len(names)}, 8.8.8.8 {good['8.8.8.8']}/{len(names)}, "
          f"wrong-source {wrong_source}, unanswered {len(pending)}")

    # 3. domain ATYP
    txid = random.randrange(1, 65535)
    a.send("dns.google", 53, dns_query("example.org", txid))
    try:
        host, port, payload = a.recv()
        ok, detail = dns_ok(payload, txid)
        check("domain-name destination dns.google:53 (header echoed)",
              ok and (host, port) == ("dns.google", 53), f"from {host}:{port} {detail}")
    except socket.timeout:
        check("domain-name destination dns.google:53 (header echoed)", False, "timeout")
    a.close()

    # 4. declared source port
    b = Association(proxy, declare_port=True)
    txid = random.randrange(1, 65535)
    b.send("8.8.8.8", 53, dns_query("example.net", txid))
    try:
        host, port, payload = b.recv()
        ok, detail = dns_ok(payload, txid)
        check("association with declared client UDP port", ok and host == "8.8.8.8", detail)
    except socket.timeout:
        check("association with declared client UDP port", False, "timeout")
    b.close()


def start_echo():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                data, peer = sock.recvfrom(65535)
            except OSError:
                return
            sock.sendto(data, peer)

    threading.Thread(target=loop, daemon=True).start()
    return sock


def local_tests(proxy):
    echo1, echo2 = start_echo(), start_echo()
    p1, p2 = echo1.getsockname()[1], echo2.getsockname()[1]

    # 5. two local destinations, varying sizes
    a = Association(proxy)
    sent = {}
    for i in range(400):
        port = p1 if i % 2 == 0 else p2
        size = [1, 64, 512, 1200, 1400][i % 5]
        payload = struct.pack("!I", i) + os.urandom(max(0, size - 4))
        sent[i] = (port, payload)
        a.send("127.0.0.1", port, payload)
        if i % 20 == 19:
            time.sleep(0.002)
    total = len(sent)
    got = bad = 0
    deadline = time.time() + 5
    while got + bad < total and time.time() < deadline:
        try:
            host, port, payload = a.recv(timeout=1.0)
        except socket.timeout:
            break
        index = struct.unpack("!I", payload[:4])[0] if len(payload) >= 4 else -1
        if index in sent and sent[index] == (port, payload) and host == "127.0.0.1":
            got += 1
            del sent[index]
        else:
            bad += 1
    check("400 datagrams (1–1400 B) echoed via two local destinations",
          got >= 396 and bad == 0, f"{got}/400 intact, {bad} corrupted or mislabeled")

    # 6. FRAG != 0 and garbage are dropped, association still works afterwards
    a.send("127.0.0.1", p1, b"fragment", frag=1)
    a.udp.sendto(b"\x00\x00\x00\x09junk", a.relay)
    a.udp.sendto(b"\x00", a.relay)
    try:
        _, _, payload = a.recv(timeout=0.7)
        check("FRAG != 0 / malformed header dropped", False, f"unexpected reply {payload!r}")
    except socket.timeout:
        check("FRAG != 0 / malformed header dropped", True, "no reply, as expected")
    a.send("127.0.0.1", p1, b"still-alive")
    try:
        _, port, payload = a.recv(timeout=2)
        check("association still usable after dropped datagrams", payload == b"still-alive" and port == p1)
    except socket.timeout:
        check("association still usable after dropped datagrams", False, "timeout")

    # 7. closing the control connection ends the association
    a.ctrl.close()
    time.sleep(0.5)
    a.send("127.0.0.1", p1, b"after-close")
    try:
        _, _, payload = a.recv(timeout=1.0)
        check("no relay after the TCP control connection closed", False, f"got {payload!r}")
    except (socket.timeout, ConnectionError, OSError):
        check("no relay after the TCP control connection closed", True, "no reply, as expected")
    a.udp.close()

    # 8. no association at all
    stray = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stray.settimeout(1.0)
    try:
        stray.sendto(Association.header("127.0.0.1", p1) + b"stray", proxy)
        stray.recvfrom(65535)
        check("datagram without any association is ignored", False, "got a reply")
    except (socket.timeout, ConnectionError, OSError):
        check("datagram without any association is ignored", True, "no reply, as expected")
    stray.close()
    echo1.close()
    echo2.close()


def many_destinations_test(proxy, count=140):
    """More destinations than the per-association outbound cap (128): all must still be
    answered, the oldest flows are evicted (watch udpFlows in the machost STATS lines)."""
    socks = []
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        socks.append(sock)
    stop = threading.Event()

    def loop():
        import select
        while not stop.is_set():
            ready, _, _ = select.select(socks, [], [], 0.2)
            for sock in ready:
                try:
                    data, peer = sock.recvfrom(65535)
                    sock.sendto(data, peer)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    a = Association(proxy)
    answered = set()
    for round_number in range(2):
        for sock in socks:
            port = sock.getsockname()[1]
            a.send("127.0.0.1", port, struct.pack("!HB", port, round_number))
            try:
                _, from_port, payload = a.recv(timeout=2)
                if payload == struct.pack("!HB", port, round_number) and from_port == port:
                    answered.add((port, round_number))
            except socket.timeout:
                pass
    check(f"{count} destinations x 2 rounds on one association (cap 128, LRU eviction)",
          len(answered) == 2 * count, f"{len(answered)}/{2 * count} answered")
    time.sleep(1.5)  # leave the flows up long enough for a STATS line
    a.close()
    stop.set()


def idle_test(proxy, idle):
    """Run against `machost -tb.udpIdle <idle>`: the association must expire while the control
    connection stays open (udpAssoc=0 in STATS) and come back on the next datagram."""
    echo = start_echo()
    port = echo.getsockname()[1]
    a = Association(proxy)
    a.send("127.0.0.1", port, b"before")
    _, _, payload = a.recv(timeout=2)
    check("idle test: first exchange", payload == b"before")
    wait = idle * 1.5 + 2
    print(f"      idling {wait:.0f}s with the control connection open…", flush=True)
    time.sleep(wait)
    a.send("127.0.0.1", port, b"after")
    try:
        _, _, payload = a.recv(timeout=2)
        check("idle test: association re-created after expiry", payload == b"after")
    except socket.timeout:
        check("idle test: association re-created after expiry", False, "timeout")
    time.sleep(1.5)
    a.close()
    echo.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", default="127.0.0.1:11080")
    parser.add_argument("--no-internet", action="store_true")
    parser.add_argument("--internet-only", action="store_true",
                        help="skip the tests that need UDP servers on the proxy's own host "
                             "(use this when the proxy is a real phone)")
    parser.add_argument("--many", action="store_true", help="only the 140-destination eviction test")
    parser.add_argument("--idle", type=float, default=0, help="only the idle-expiry test (server idle seconds)")
    args = parser.parse_args()
    host, _, port = args.proxy.rpartition(":")
    proxy = (host, int(port))
    try:
        if args.many:
            many_destinations_test(proxy)
        elif args.idle:
            idle_test(proxy, args.idle)
        else:
            if not args.no_internet:
                internet_tests(proxy)
            if not args.internet_only:
                local_tests(proxy)
    except Exception as error:  # noqa: BLE001 - report and fail
        check("test run completed", False, f"{type(error).__name__}: {error}")
    print(f"\nUDP: {'ALL PASSED' if not FAILED else 'FAILED: ' + ', '.join(FAILED)}")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
