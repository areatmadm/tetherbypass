#!/usr/bin/env python3
"""Keep poking a SOCKS5 proxy and log whether it still answers (standard library only).

    python3 tools/probe_loop.py --proxy 192.168.43.1:1080 --interval 10 --duration 600

Every interval it makes
  * a fresh CONNECT to example.com:80 and a tiny HTTP HEAD request   (new TCP session each time)
  * one DNS query to 1.1.1.1:53 over a long-lived UDP association     (re-opened if it breaks)
and prints one line with the wall-clock time and both latencies. Meant for checking that the
phone app survives screen-off / Doze: a few hundred bytes per round, so it costs almost no data.
"""
import argparse
import os
import socket
import struct
import sys
import time


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def socks_request(proxy, cmd, addr_bytes, port, timeout):
    s = socket.create_connection(proxy, timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        raise RuntimeError("no-auth refused")
    s.sendall(b"\x05" + bytes([cmd]) + b"\x00" + addr_bytes + struct.pack("!H", port))
    ver, rep, _rsv, atyp = recv_exact(s, 4)
    host = recv_exact(s, {1: 4, 4: 16}[atyp])
    bport = struct.unpack("!H", recv_exact(s, 2))[0]
    if rep != 0:
        s.close()
        raise RuntimeError("REP=%d" % rep)
    family = socket.AF_INET if atyp == 1 else socket.AF_INET6
    return s, (socket.inet_ntop(family, host), bport)


def tcp_probe(proxy, timeout):
    name = b"example.com"
    s, _ = socks_request(proxy, 1, b"\x03" + bytes([len(name)]) + name, 80, timeout)
    try:
        s.sendall(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        head = s.recv(64)
        if not head.startswith(b"HTTP/1."):
            raise RuntimeError("unexpected answer %r" % head[:20])
    finally:
        s.close()


class Association:
    def __init__(self, proxy, timeout):
        self.ctrl, self.relay = socks_request(proxy, 3, b"\x01" + bytes(4), 0, timeout)
        family = socket.AF_INET6 if ":" in self.relay[0] else socket.AF_INET
        self.udp = socket.socket(family, socket.SOCK_DGRAM)
        self.udp.settimeout(timeout)

    def dns(self):
        qid = os.urandom(2)
        query = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        self.udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + query, self.relay)
        while True:
            data, _ = self.udp.recvfrom(4096)
            if data[10:12] == qid:  # 10-byte IPv4 SOCKS header, then the DNS id
                return

    def close(self):
        for c in (self.udp, self.ctrl):
            try:
                c.close()
            except OSError:
                pass


def timed(fn):
    t0 = time.time()
    try:
        fn()
        return "%5.0f ms" % ((time.time() - t0) * 1000), True
    except Exception as e:  # report and keep going
        return "FAIL after %.1f s (%s: %s)" % (time.time() - t0, type(e).__name__, e), False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proxy", default="127.0.0.1:1080")
    ap.add_argument("--interval", type=float, default=10)
    ap.add_argument("--duration", type=float, default=300)
    ap.add_argument("--timeout", type=float, default=8)
    args = ap.parse_args()
    host, _, port = args.proxy.rpartition(":")
    proxy = (host, int(port))

    assoc = None
    reopened = rounds = tcp_fail = udp_fail = 0
    end = time.time() + args.duration
    while time.time() < end:
        started = time.time()
        rounds += 1
        tcp, tcp_ok = timed(lambda: tcp_probe(proxy, args.timeout))
        note = ""
        if assoc is None:
            try:
                assoc = Association(proxy, args.timeout)
                if rounds > 1:
                    reopened += 1
                    note = "  (association re-opened)"
            except Exception as e:
                note = "  (association failed: %s)" % e
        if assoc is not None:
            udp, udp_ok = timed(assoc.dns)
            if not udp_ok:
                assoc.close()
                assoc = None
        else:
            udp, udp_ok = "FAIL (no association)", False
        tcp_fail += not tcp_ok
        udp_fail += not udp_ok
        print("%s  tcp %s   udp %s%s" % (time.strftime("%H:%M:%S"), tcp, udp, note), flush=True)
        time.sleep(max(0.0, args.interval - (time.time() - started)))
    if assoc is not None:
        assoc.close()
    print("summary: %d rounds, tcp failures %d, udp failures %d, association re-opened %d times"
          % (rounds, tcp_fail, udp_fail, reopened), flush=True)
    return 1 if tcp_fail or udp_fail else 0


if __name__ == "__main__":
    sys.exit(main())
