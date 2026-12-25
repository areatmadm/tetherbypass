#!/usr/bin/env python3
"""Exercise a local instance of either mobile proxy core without Internet access."""
import argparse
import contextlib
import http.server
import socket
import socketserver
import threading


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        result = f"{self.path}|{self.headers['Host']}|{self.headers.get('X-Hop')}|{self.headers.get('Proxy-Authorization')}"
        encoded = result.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_args):
        pass


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        if data:
            self.request.sendall(data)


@contextlib.contextmanager
def running(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def request(proxy, message):
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(message)
        with client.makefile("rb") as response:
            return response.read()


def connect_test(proxy, port):
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(
            f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii")
            + b"early-data"
        )
        with client.makefile("rb") as response:
            assert response.readline() == b"HTTP/1.1 200 Connection Established\r\n"
            assert response.readline() == b"\r\n"
            assert response.read(10) == b"early-data"


def socks_test(proxy, port):
    with socket.create_connection(proxy, timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        with client.makefile("rb") as response:
            assert response.read(2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
            head = response.read(4)
            assert head[:3] == b"\x05\x00\x00"
            response.read({1: 4, 4: 16}[head[3]] + 2)
            client.sendall(b"socks")
            assert response.read(5) == b"socks"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port", type=int, help="listening TCP port of local mobile proxy")
    proxy = ("127.0.0.1", parser.parse_args().port)
    with running(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)) as port:
        authority = f"127.0.0.1:{port}"
        plain = f"GET http://{authority}/path?q=1 HTTP/1.1\r\n".encode("ascii")
        response = request(proxy, plain + (
            b"Host: ignored.invalid\r\n"
            b"Connection: x-hop\r\nX-Hop: remove\r\nProxy-Authorization: remove\r\n\r\n"
            b"GET /injected HTTP/1.1\r\n\r\n"
        ))
        assert response.endswith(f"/path?q=1|{authority}|None|None".encode("ascii"))
        assert request(proxy, plain + b"Transfer-Encoding: chunked\r\n\r\n").startswith(b"HTTP/1.1 400")
        assert request(proxy, plain + b"Content-Length: 5\r\n\r\n").startswith(b"HTTP/1.1 400")
        assert request(proxy, plain.replace(b"GET ", b"POST ") + b"\r\n").startswith(b"HTTP/1.1 501")

    with running(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)) as port:
        connect_test(proxy, port)
        socks_test(proxy, port)
    print("HTTP forwarding, framing rejection, CONNECT and SOCKS5 passed")


if __name__ == "__main__":
    main()
