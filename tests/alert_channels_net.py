# SPDX-License-Identifier: Apache-2.0
"""A fake network for alert_channels.http: DNS answers, the address each
connection goes to, the TLS server name, the bytes sent and a canned answer."""
from __future__ import annotations

import io
import socket
import ssl
from dataclasses import dataclass, field


class FakeSocket:
    def __init__(self, answer: bytes) -> None:
        self.sent = b""
        self._answer = answer
        self.timeouts: list[float] = []
        self.shut = False

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def makefile(self, *_a, **_k):
        return io.BytesIO(self._answer)

    def setsockopt(self, *_a) -> None:
        pass

    def shutdown(self, _how: int) -> None:
        self.shut = True

    def settimeout(self, seconds: float) -> None:
        self.timeouts.append(seconds)

    def close(self) -> None:
        pass


def answer(status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> bytes:
    lines = [f"HTTP/1.1 {status} X"] + [f"{k}: {v}" for k, v in (headers or {}).items()]
    lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


@dataclass
class Net:
    dns: dict[str, list[str]] = field(default_factory=dict)
    reply: bytes = answer(200, b"{}")
    connect_error: Exception | None = None
    connects: list[tuple[str, int]] = field(default_factory=list)
    server_names: list[str | None] = field(default_factory=list)
    sockets: list[FakeSocket] = field(default_factory=list)
    lookups: list[str] = field(default_factory=list)

    def getaddrinfo(self, host, port, *a, **k):
        self.lookups.append(host)
        if host not in self.dns:
            raise socket.gaierror(f"no such host {host}")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port)) for ip in self.dns[host]]

    def create_connection(self, address, *a, **k):
        self.connects.append(address)
        if self.connect_error is not None:
            raise self.connect_error
        sock = FakeSocket(self.reply)
        self.sockets.append(sock)
        return sock

    def wrap_socket(self, sock, *a, server_hostname=None, **k):
        self.server_names.append(server_hostname)
        return sock

    @property
    def sent(self) -> bytes:
        return b"".join(s.sent for s in self.sockets)

    def install(self, monkeypatch) -> "Net":
        monkeypatch.setattr(socket, "getaddrinfo", self.getaddrinfo)
        monkeypatch.setattr(socket, "create_connection", self.create_connection)
        # The watchdog duplicates the real socket's descriptor; a fake has none.
        monkeypatch.setattr("boxmunge.alert_channels.http._duplicate", lambda sock: sock)
        monkeypatch.setattr(ssl.SSLContext, "wrap_socket",
                            lambda ctx, sock, *a, **k: self.wrap_socket(sock, *a, **k))
        return self
