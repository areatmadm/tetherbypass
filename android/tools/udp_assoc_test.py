#!/usr/bin/env python3
"""End-to-end test of SOCKS5 UDP ASSOCIATE (Python 3 standard library only).

    python3 tools/udp_assoc_test.py --proxy 127.0.0.1:12080
    python3 tools/udp_assoc_test.py --proxy 127.0.0.1:12080 --idle 5   # server started with a 5 s idle timeout

What it checks:
  * one association carries DNS queries to 1.1.1.1:53 and 8.8.8.8:53 and the answers are valid
  * answers are labelled with the address of the server that really sent them (also when interleaved)
  * domain-name destinations (ATYP 3), optionally IPv6 (ATYP 4)
  * FRAG != 0 datagrams are dropped
  * (proxy on this machine only) full-cone behaviour and payload integrity against a local echo
    server that answers from a second port, and that a second client socket cannot use the relay
  * the association dies when the TCP control connection closes
  * with --idle N: the server ends an idle association after about N seconds

Exit status 0 when every check passed.
"""
import argparse
import ipaddress
import os
import socket
import struct
import sys
import threading
import time

results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, (" - " + detail) if detail else ""))
    return ok


def skip(name, detail):
    print("SKIP  %s - %s" % (name, detail))


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("control connection closed after %d of %d bytes" % (len(data), n))
        data += chunk
    return data


def open_association(proxy):
    """Returns (control socket, relay address tuple)."""
    ctrl = socket.create_connection(proxy, timeout=10)
    ctrl.sendall(b"\x05\x01\x00")
    if recv_exact(ctrl, 2) != b"\x05\x00":
        raise RuntimeError("proxy refused the no-auth method")
    # UDP ASSOCIATE with 0.0.0.0:0: "I do not know my source address yet".
    ctrl.sendall(b"\x05\x03\x00\x01" + bytes(6))
    ver, rep, _rsv, atyp = recv_exact(ctrl, 4)
    if ver != 5 or rep != 0:
        raise RuntimeError("UDP ASSOCIATE failed, REP=%d" % rep)
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, recv_exact(ctrl, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(ctrl, 16))
    else:
        raise RuntimeError("unexpected ATYP %d in reply" % atyp)
    port = struct.unpack("!H", recv_exact(ctrl, 2))[0]
    return ctrl, (host, port)


def wrap(host, port, payload, frag=0, force_domain=False):
    try:
        ip = None if force_domain else ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        name = host.encode("ascii")
        addr = b"\x03" + bytes([len(name)]) + name
    elif ip.version == 4:
        addr = b"\x01" + ip.packed
    else:
        addr = b"\x04" + ip.packed
    return b"\x00\x00" + bytes([frag]) + addr + struct.pack("!H", port) + payload


def unwrap(data):
    """Returns (frag, source host, source port, payload)."""
    if len(data) < 4 or data[0] != 0 or data[1] != 0:
        raise ValueError("bad RSV / short datagram")
    frag, atyp = data[2], data[3]
    if atyp == 1:
        host, off = socket.inet_ntop(socket.AF_INET, data[4:8]), 8
    elif atyp == 4:
        host, off = socket.inet_ntop(socket.AF_INET6, data[4:20]), 20
    elif atyp == 3:
        n = data[4]
        host, off = data[5:5 + n].decode("ascii"), 5 + n
    else:
        raise ValueError("bad ATYP %d" % atyp)
    port = struct.unpack("!H", data[off:off + 2])[0]
    return frag, host, port, data[off + 2:]


def dns_query(name):
    qid = struct.unpack("!H", os.urandom(2))[0]
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # A, IN
    return qid, struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question, question


def dns_validate(resp, qid, question):
    """Returns (ok, detail). Checks id, QR, RCODE, echoed question and at least one A record."""
    if len(resp) < 12:
        return False, "short response"
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
    if rid != qid:
        return False, "id mismatch"
    if not flags & 0x8000:
        return False, "QR bit not set"
    if flags & 0x000F:
        return False, "RCODE=%d" % (flags & 0xF)
    if qd != 1 or resp[12:12 + len(question)] != question:
        return False, "question not echoed"
    if an < 1:
        return False, "no answers"
    off = 12 + len(question)
    addrs = []
    for _ in range(an):
        # name: either a compression pointer or labels
        while True:
            if off >= len(resp):
                return False, "truncated answer"
            n = resp[off]
            if n & 0xC0 == 0xC0:
                off += 2
                break
            off += 1 + n
            if n == 0:
                break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            addrs.append(socket.inet_ntop(socket.AF_INET, resp[off:off + 4]))
        off += rdlen
    if not addrs:
        return False, "no A record among %d answers" % an
    return True, "%d answer(s), A=%s" % (an, ",".join(addrs))


def recv_wrapped(udp, timeout):
    udp.settimeout(timeout)
    data, _ = udp.recvfrom(70000)
    return unwrap(data)


def dns_roundtrip(udp, relay, server, name, label, expect_sources=None, force_domain=False):
    qid, query, question = dns_query(name)
    last = "no reply"
    for attempt in range(3):  # UDP: allow for loss on the real internet
        udp.sendto(wrap(server, 53, query, force_domain=force_domain), relay)
        try:
            frag, src, sport, payload = recv_wrapped(udp, 3)
        except socket.timeout:
            last = "timeout (attempt %d)" % (attempt + 1)
            continue
        ok, detail = dns_validate(payload, qid, question)
        want = expect_sources or [server]
        src_ok = ipaddress.ip_address(src) in [ipaddress.ip_address(w) for w in want] and sport == 53
        return check(label, ok and src_ok and frag == 0,
                     "%s from %s:%d, %s" % (name, src, sport, detail))
    return check(label, False, last)


def local_echo_server(family=socket.AF_INET, addr="127.0.0.1"):
    """Loopback echo server that also answers every datagram from a *different* socket/port."""
    rx = socket.socket(family, socket.SOCK_DGRAM)
    rx.bind((addr, 0))
    tx = socket.socket(family, socket.SOCK_DGRAM)
    tx.bind((addr, 0))

    def loop():
        while True:
            try:
                data, peer = rx.recvfrom(70000)
            except OSError:
                return
            rx.sendto(data, peer)           # from the port the client addressed
            tx.sendto(data[::-1], peer)     # and from a port the client never sent to

    threading.Thread(target=loop, daemon=True).start()
    return rx, tx


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--proxy", default="127.0.0.1:1080", help="host:port of the SOCKS5 proxy")
    ap.add_argument("--idle", type=float, default=0,
                    help="also test the idle timeout; give the server's timeout in seconds")
    ap.add_argument("--ipv6", action="store_true", help="fail (instead of skip) when the IPv6 check gets no answer")
    args = ap.parse_args()
    phost, _, pport = args.proxy.rpartition(":")
    proxy = (phost, int(pport))
    local_proxy = phost in ("127.0.0.1", "localhost", "::1")

    ctrl, relay = open_association(proxy)
    print("association open, relay at %s:%d" % relay)
    check("BND.ADDR is the control connection's address",
          ipaddress.ip_address(relay[0]) == ipaddress.ip_address(ctrl.getpeername()[0]),
          "BND=%s control peer=%s" % (relay[0], ctrl.getpeername()[0]))
    family = socket.AF_INET6 if ":" in relay[0] else socket.AF_INET
    udp = socket.socket(family, socket.SOCK_DGRAM)
    udp.bind((ctrl.getsockname()[0], 0))

    # 1/2: two resolvers over the same association.
    dns_roundtrip(udp, relay, "1.1.1.1", "example.com", "DNS via 1.1.1.1:53 (ATYP IPv4)")
    dns_roundtrip(udp, relay, "8.8.8.8", "example.org", "DNS via 8.8.8.8:53 (same association)")

    # 3: both queries in flight at once; each answer must carry its real sender.
    q1 = dns_query("www.wikipedia.org")
    q2 = dns_query("www.kernel.org")
    pending = {"1.1.1.1": q1, "8.8.8.8": q2}
    for server, (_qid, query, _question) in pending.items():
        udp.sendto(wrap(server, 53, query), relay)
    good = 0
    deadline = time.time() + 5
    while pending and time.time() < deadline:
        try:
            _frag, src, _sport, payload = recv_wrapped(udp, max(0.1, deadline - time.time()))
        except socket.timeout:
            break
        if src in pending:
            qid, _query, question = pending.pop(src)
            if dns_validate(payload, qid, question)[0]:
                good += 1
    check("interleaved queries demultiplexed by sender", good == 2, "%d of 2 matched" % good)

    # 4: domain-name destination.
    dns_roundtrip(udp, relay, "dns.google", "example.net", "DNS via dns.google:53 (ATYP domain)",
                  expect_sources=["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
                  force_domain=True)

    # 5: IPv6 destination (needs IPv6 connectivity on the proxy's outbound network).
    qid, query, question = dns_query("example.com")
    udp.sendto(wrap("2606:4700:4700::1111", 53, query), relay)
    try:
        _frag, src, sport, payload = recv_wrapped(udp, 3)
        ok, detail = dns_validate(payload, qid, question)
        check("DNS via [2606:4700:4700::1111]:53 (ATYP IPv6)",
              ok and ipaddress.ip_address(src) == ipaddress.ip_address("2606:4700:4700::1111"),
              "from [%s]:%d, %s" % (src, sport, detail))
    except socket.timeout:
        if args.ipv6:
            check("DNS via [2606:4700:4700::1111]:53 (ATYP IPv6)", False, "timeout")
        else:
            skip("DNS via [2606:4700:4700::1111]:53 (ATYP IPv6)", "no answer; proxy has no IPv6 route?")

    # 6: fragments are dropped.
    qid, query, question = dns_query("example.com")
    udp.sendto(wrap("1.1.1.1", 53, query, frag=1), relay)
    try:
        recv_wrapped(udp, 1.5)
        check("FRAG != 0 dropped", False, "got an answer to a fragmented datagram")
    except socket.timeout:
        check("FRAG != 0 dropped", True, "no answer within 1.5 s")

    if local_proxy:
        # 7: payload integrity + full cone against a local echo server.
        rx, tx = local_echo_server()
        target = rx.getsockname()
        for size in (1, 1200, 1472, 9000):
            payload = os.urandom(size)
            udp.sendto(wrap(target[0], target[1], payload), relay)
            got = {}
            try:
                for _ in range(2):
                    _frag, src, sport, data = recv_wrapped(udp, 2)
                    got[sport] = data
            except socket.timeout:
                pass
            ok = got.get(target[1]) == payload and got.get(tx.getsockname()[1]) == payload[::-1]
            check("echo %5d bytes, plus reply from a port never addressed (full cone)" % size, ok,
                  "got replies from ports %s" % sorted(got))

        # 8: a second socket on the same host must not be able to use the relay.
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        other.bind(("127.0.0.1", 0))
        other.sendto(wrap(target[0], target[1], b"intruder"), relay)
        other.settimeout(1.0)
        try:
            other.recvfrom(70000)
            check("second client socket ignored", False, "it received a reply")
        except socket.timeout:
            # ...and nothing addressed to it may leak to the real client either
            try:
                recv_wrapped(udp, 0.3)
                check("second client socket ignored", False, "its datagram was relayed")
            except socket.timeout:
                check("second client socket ignored", True, "no reply within 1 s")
        other.close()
        rx.close()
        tx.close()

        # 8b: the same over IPv6 loopback: control connection, relay and destination all on ::1.
        try:
            ctrl6, relay6 = open_association(("::1", proxy[1]))
            rx, tx = local_echo_server(socket.AF_INET6, "::1")
        except OSError as e:
            ctrl6 = None
            skip("IPv6 loopback association", str(e))
        if ctrl6:
            udp6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            udp6.bind(("::1", 0))
            payload = os.urandom(1200)
            udp6.sendto(wrap("::1", rx.getsockname()[1], payload), relay6[:2])
            got = {}
            try:
                for _ in range(2):
                    _frag, src, sport, data = recv_wrapped(udp6, 2)
                    got[(src, sport)] = data
            except socket.timeout:
                pass
            ok = (relay6[0] == "::1" and got.get(("::1", rx.getsockname()[1])) == payload
                  and got.get(("::1", tx.getsockname()[1])) == payload[::-1])
            check("IPv6 loopback association: BND.ADDR ::1, ATYP IPv6 both ways", ok,
                  "relay [%s]:%d, replies from %s" % (relay6[0], relay6[1], sorted(got)))
            for c in (udp6, ctrl6, rx, tx):
                c.close()
    else:
        skip("local echo / full-cone / second-socket checks", "proxy is not on this machine")

    # 9: closing the control connection ends the association.
    ctrl.close()
    time.sleep(0.5)
    probe = socket.socket(family, socket.SOCK_DGRAM)
    probe.bind((udp.getsockname()[0], 0))
    qid, query, question = dns_query("example.com")
    dead = True
    detail = "no answer within 2 s"
    try:
        udp.sendto(wrap("1.1.1.1", 53, query), relay)
        recv_wrapped(udp, 2)
        dead, detail = False, "relay still answered after the control connection closed"
    except socket.timeout:
        pass
    except OSError as e:  # ICMP port unreachable surfaced by the OS
        detail = "send/recv failed: %s" % e
    if dead and local_proxy:
        # On loopback the relay port must now be closed: a connected socket sees ICMP port unreachable.
        probe.connect(relay)
        probe.settimeout(1.0)
        try:
            probe.send(b"x")
            time.sleep(0.1)
            probe.send(b"x")
            probe.recv(10)
            dead, detail = False, "relay port still open"
        except ConnectionRefusedError:
            detail += "; relay port closed (ICMP port unreachable)"
        except socket.timeout:
            detail += "; relay port silent"
    check("association ends when the control connection closes", dead, detail)
    probe.close()
    udp.close()

    # 10: idle timeout.
    if args.idle > 0:
        ctrl, relay = open_association(proxy)
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.bind((ctrl.getsockname()[0], 0))
        dns_roundtrip(udp, relay, "1.1.1.1", "example.com", "idle test: association works first")
        started = time.time()
        ctrl.settimeout(args.idle * 1.5 + 5)
        try:
            closed = ctrl.recv(1) == b""
            detail = "server closed the control connection after %.1f s" % (time.time() - started)
        except socket.timeout:
            closed, detail = False, "control connection still open after %.1f s" % (time.time() - started)
        except OSError as e:
            closed, detail = True, "control connection reset after %.1f s (%s)" % (time.time() - started, e)
        took = time.time() - started
        check("idle association closed by the server", closed and took >= args.idle * 0.9, detail)
        ctrl.close()
        udp.close()

    failed = [name for name, ok in results if not ok]
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
