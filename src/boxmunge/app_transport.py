# SPDX-License-Identifier: Apache-2.0
"""Bounded JSON HTTP over an inode-pinned private Unix socket."""
import http.client
import os
import socket
import threading

from boxmunge.app_socket import connect


class TransportError(OSError):
    def __init__(self, message, *, may_have_run=False):
        super().__init__(message)
        self.may_have_run = may_have_run


class UnixTransport:
    def __init__(self, *, connector=None):
        self.connector = connector

    def request(self, socket_path, uid, gid, method, path, body, headers, timeout_ms, max_bytes):
        connection = http.client.HTTPConnection("app", timeout=timeout_ms / 1000)
        sent = False
        try:
            connection.sock = (self.connector or connect)(socket_path, uid=uid, gid=gid, timeout=timeout_ms / 1000)
        except OSError as exc:
            raise TransportError(str(exc)) from exc
        peer = connection.sock
        watchdog_peer = socket.socket(fileno=os.dup(peer.fileno()))
        guard = threading.Lock()
        expired = threading.Event()
        def expire():
            expired.set()
            with guard:
                try:
                    watchdog_peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        timer = threading.Timer(timeout_ms / 1000, expire)
        timer.daemon = True
        timer.start()
        try:
            sent = True
            connection.request(method, path, body=body, headers={**headers, "Content-Type": "application/json",
                                                                "Accept": "application/json", "Connection": "close"})
            response = connection.getresponse()
            if not 200 <= response.status < 300:
                raise TransportError(f"App returned HTTP {response.status}; redirects are refused.", may_have_run=method == "POST")
            types = response.headers.get_all("Content-Type", [])
            if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
                raise TransportError("App must return one application/json Content-Type.", may_have_run=method == "POST")
            if response.headers.get("Content-Encoding") not in (None, "identity"):
                raise TransportError("Compressed app responses are refused. Return plain JSON.", may_have_run=method == "POST")
            raw = response.read(max_bytes + 1)
            if expired.is_set():
                raise TransportError("App exceeded its declared time limit.", may_have_run=method == "POST")
            if len(raw) > max_bytes:
                raise TransportError("App JSON response exceeded its declared size limit.", may_have_run=method == "POST")
            return raw
        except TransportError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError("App connection failed or exceeded its declared time limit.", may_have_run=sent and method == "POST") from exc
        finally:
            timer.cancel()
            connection.close()
            with guard:
                watchdog_peer.close()
