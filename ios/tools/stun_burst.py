#!/usr/bin/env python3
"""Non-DNS UDP check through the proxy using public STUN servers (stdlib only).

Sends bursts of STUN binding requests over one UDP association and counts the answers; the
answers also carry the address the server saw, i.e. the proxy's real egress address (on a
phone with "force cellular" on, that must be the carrier's, not the Wi-Fi's). Each request
is 20 bytes, so a full run costs a few KB.

Usage: stun_burst.py --proxy 192.168.0.23:1080 [--burst 20] [--runs 5]
"""
import argparse
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from udp_test import Association  # noqa: E402

MAGIC = 0x2112A442


def request():
    txid = os.urandom(12)
    return txid, struct.pack("!HHI", 0x0001, 0, MAGIC) + txid


def parse(packet):
    """(transaction id, XOR-MAPPED-ADDRESS as text or None)"""
    if len(packet) < 20:
        return None, None
    txid = packet[8:20]
    mapped = None
    offset = 20
    while offset + 4 <= len(packet):
        kind, length = struct.unpack("!HH", packet[offset:offset + 4])
        value = packet[offset + 4:offset + 4 + length]
        if kind == 0x0020 and len(value) >= 8:
            if value[1] == 1:
                raw = bytes(a ^ b for a, b in zip(value[4:8], struct.pack("!I", MAGIC)))
                mapped = socket.inet_ntoa(raw)
            else:
                key = struct.pack("!I", MAGIC) + txid
                raw = bytes(a ^ b for a, b in zip(value[4:20], key))
                mapped = socket.inet_ntop(socket.AF_INET6, raw)
        offset += 4 + length + ((4 - length % 4) % 4)
    return txid, mapped


def run(proxy, label, host, port, burst):
    assoc = Association(proxy)
    sent = {}
    for _ in range(burst):
        txid, packet = request()
        sent[txid] = time.time()
        assoc.send(host, port, packet)
    answered = 0
    seen = set()
    slowest = 0.0
    deadline = time.time() + 4
    while sent and time.time() < deadline:
        try:
            _, _, payload = assoc.recv(timeout=max(0.1, deadline - time.time()))
        except socket.timeout:
            break
        txid, mapped = parse(payload)
        if txid in sent:
            slowest = max(slowest, time.time() - sent.pop(txid))
            answered += 1
            if mapped:
                seen.add(mapped)
    assoc.close()
    print(f"[{'PASS' if answered == burst else 'FAIL'}] {label}: {answered}/{burst} answered, "
          f"slowest {slowest:.2f}s, egress address seen by the server: {', '.join(sorted(seen)) or '-'}",
          flush=True)
    return answered == burst


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--burst", type=int, default=20)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    host, _, port = args.proxy.rpartition(":")
    proxy = (host, int(port))
    literal = socket.getaddrinfo("stun.l.google.com", 19302, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    ok = True
    for index in range(args.runs):
        ok &= run(proxy, f"IPv4 literal {literal}:19302 #{index + 1}", literal, 19302, args.burst)
        time.sleep(1)
    ok &= run(proxy, "by name stun.l.google.com:19302", "stun.l.google.com", 19302, args.burst)
    print(f"\nSTUN: {'ALL PASSED' if ok else 'SOME FAILED'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
