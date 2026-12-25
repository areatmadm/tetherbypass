#!/usr/bin/env python3
"""Background keep-alive watch for TetherBypass (stdlib only).

Every --interval seconds, sends one tiny HTTP request (TCP CONNECT) and one DNS query
(UDP ASSOCIATE) through the proxy and logs a timestamped line; prints a summary at the end.
Put the app in the background / lock the phone, then run e.g.

    python3 tools/bg_watch.py --proxy 172.20.10.1:1080 --minutes 30
    python3 tools/bg_watch.py --proxy 192.168.0.23:1080 --minutes 10 --device <UDID>

With --device (a devicectl identifier) each line also records whether the phone is locked
and whether the app process is still alive. Uses roughly 1 KB of mobile data per round.
"""
import argparse
import json
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from udp_test import Association, dns_ok, dns_query, read_reply, recv_exact  # noqa: E402

HTTP_HOST = "captive.apple.com"


def tcp_round(proxy):
    """CONNECT by name, GET a ~70 byte page. Returns (ok, detail)."""
    start = time.time()
    try:
        sock = socket.create_connection(proxy, timeout=8)
        sock.settimeout(12)
        sock.sendall(b"\x05\x01\x00")
        if recv_exact(sock, 2) != b"\x05\x00":
            return False, "negotiation refused"
        name = HTTP_HOST.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", 80))
        _, rep, _, _ = read_reply(sock)
        if rep != 0:
            return False, f"REP={rep}"
        sock.sendall(f"GET /hotspot-detect.html HTTP/1.0\r\nHost: {HTTP_HOST}\r\n\r\n".encode())
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
        ok = data.startswith(b"HTTP/1.") and b" 200 " in data[:16] and b"Success" in data
        return ok, f"{len(data)}B in {time.time() - start:.2f}s"
    except Exception as error:  # noqa: BLE001
        return False, f"{type(error).__name__}: {error}"


def udp_round(proxy):
    start = time.time()
    assoc = None
    try:
        assoc = Association(proxy)
        txid = random.randrange(1, 65535)
        assoc.send("1.1.1.1", 53, dns_query("example.com", txid))
        _, _, payload = assoc.recv(timeout=6)
        ok, detail = dns_ok(payload, txid)
        return ok, f"{detail} in {time.time() - start:.2f}s"
    except Exception as error:  # noqa: BLE001
        return False, f"{type(error).__name__}: {error}"
    finally:
        if assoc:
            assoc.close()


def device_state(device):
    """(locked, app_alive) via devicectl; None where it could not be read."""
    locked = alive = None
    with tempfile.NamedTemporaryFile(suffix=".json") as out:
        try:
            subprocess.run(["xcrun", "devicectl", "device", "info", "lockState", "--device", device,
                            "--json-output", out.name], capture_output=True, timeout=20)
            locked = json.load(open(out.name))["result"]["passcodeRequired"]
        except Exception:  # noqa: BLE001
            pass
        try:
            subprocess.run(["xcrun", "devicectl", "device", "info", "processes", "--device", device,
                            "--json-output", out.name], capture_output=True, timeout=30)
            processes = json.load(open(out.name))["result"]["runningProcesses"]
            alive = any("TetherBypass.app/" in p.get("executable", "") for p in processes)
        except Exception:  # noqa: BLE001
            pass
    return locked, alive


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--proxy", required=True, help="host:port of the phone's proxy")
    parser.add_argument("--minutes", type=float, default=10)
    parser.add_argument("--interval", type=float, default=20)
    parser.add_argument("--device", help="devicectl device identifier (optional)")
    args = parser.parse_args()
    host, _, port = args.proxy.rpartition(":")
    proxy = (host, int(port))

    rounds = tcp_fail = udp_fail = 0
    first_locked = None
    locked_rounds = locked_fail = 0
    longest_gap = 0.0
    last_ok = start = time.time()
    end = start + args.minutes * 60
    while True:
        began = time.time()
        tcp_ok, tcp_detail = tcp_round(proxy)
        udp_ok, udp_detail = udp_round(proxy)
        rounds += 1
        tcp_fail += not tcp_ok
        udp_fail += not udp_ok
        if tcp_ok and udp_ok:
            longest_gap = max(longest_gap, began - last_ok)
            last_ok = began
        extra = ""
        if args.device:
            locked, alive = device_state(args.device)
            extra = f" | locked={locked} app_alive={alive}"
            if locked:
                locked_rounds += 1
                locked_fail += not (tcp_ok and udp_ok)
                if first_locked is None:
                    first_locked = began - start
        print(f"{time.strftime('%H:%M:%S')} +{began - start:6.0f}s "
              f"TCP {'ok  ' if tcp_ok else 'FAIL'} ({tcp_detail}) | "
              f"UDP {'ok  ' if udp_ok else 'FAIL'} ({udp_detail}){extra}", flush=True)
        if time.time() + args.interval > end:
            break
        time.sleep(max(0, args.interval - (time.time() - began)))

    elapsed = time.time() - start
    print(f"\nSUMMARY: {rounds} rounds over {elapsed / 60:.1f} min, TCP failures {tcp_fail}, "
          f"UDP failures {udp_fail}, longest gap between good rounds {longest_gap:.0f}s")
    if args.device:
        if first_locked is None:
            print("SUMMARY: the phone was never seen locked during this run")
        else:
            print(f"SUMMARY: first seen locked at +{first_locked:.0f}s; {locked_rounds} rounds while locked, "
                  f"{locked_fail} of them failed")
    sys.exit(1 if tcp_fail or udp_fail else 0)


if __name__ == "__main__":
    main()
