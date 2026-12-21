#!/usr/bin/env python3
"""Lightweight Data Network (DN) HTTP/TCP test server bound to ogstun (10.45.0.1).

Handles normal HTTP GET requests and holds idle Slowloris connections concurrently
without exhausting OS threads via selectors-based non-blocking I/O.
"""

from __future__ import annotations

import argparse
import selectors
import signal
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_utils import DEFAULT_DN_IP, validate_lab_target

HTTP_OK_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 2\r\n"
    b"Connection: close\r\n\r\nOK"
)


class NonBlockingHTTPServer:
    """Minimal non-blocking HTTP server for normal GETs and Slowloris testing."""

    def __init__(self, host: str, port: int, max_conns: int = 512) -> None:
        self.host = validate_lab_target(host)
        self.port = port
        self.max_conns = max_conns
        self.sel = selectors.DefaultSelector()
        self.conns: dict[socket.socket, bytearray] = {}
        self.running = False
        self.sock: socket.socket | None = None

    def start(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen(self.max_conns)
        self.sock.setblocking(False)
        self.sel.register(self.sock, selectors.EVENT_READ, data=None)
        self.running = True

    def _close_conn(self, conn: socket.socket) -> None:
        try:
            self.sel.unregister(conn)
        except Exception:
            pass
        self.conns.pop(conn, None)
        try:
            conn.close()
        except Exception:
            pass

    def serve_forever(self) -> None:
        if not self.running:
            self.start()
        while self.running:
            events = self.sel.select(timeout=0.5)
            for key, _ in events:
                if key.data is None:
                    self._accept()
                else:
                    self._read(key.fileobj)

    def _accept(self) -> None:
        assert self.sock is not None
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        if len(self.conns) >= self.max_conns:
            conn.close()
            return
        conn.setblocking(False)
        self.conns[conn] = bytearray()
        self.sel.register(conn, selectors.EVENT_READ, data=conn)

    def _read(self, conn: socket.socket) -> None:
        try:
            chunk = conn.recv(2048)
        except OSError:
            self._close_conn(conn)
            return
        if not chunk:
            self._close_conn(conn)
            return
        buf = self.conns.get(conn)
        if buf is None:
            return
        buf.extend(chunk)
        if b"\r\n\r\n" in buf or len(buf) > 8192:
            try:
                conn.sendall(HTTP_OK_RESPONSE)
            except OSError:
                pass
            self._close_conn(conn)

    def stop(self) -> None:
        self.running = False
        for conn in list(self.conns):
            self._close_conn(conn)
        if self.sock is not None:
            try:
                self.sel.unregister(self.sock)
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        self.sel.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="5G Data Network HTTP test server")
    parser.add_argument("--host", default=DEFAULT_DN_IP, help="Bind IP on ogstun")
    parser.add_argument("--port", type=int, default=8080, help="TCP listen port")
    args = parser.parse_args()

    server = NonBlockingHTTPServer(args.host, args.port)
    signal.signal(signal.SIGTERM, lambda *_: server.stop())
    signal.signal(signal.SIGINT, lambda *_: server.stop())
    server.start()
    print(f"[dn_server] Listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.stop()
        time.sleep(0.05)


if __name__ == "__main__":
    main()
