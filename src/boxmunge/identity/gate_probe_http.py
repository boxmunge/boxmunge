# SPDX-License-Identifier: Apache-2.0
"""The gate probe's HTTP layer: one HTTPS request to a Caddy listener.

A request names the site by SNI and Host and goes to a fixed address (the
box's 127.0.0.1:443, or the throwaway Caddy's listener inside its network
namespace). Header lines are sent exactly as given, repeats included (two
`Cookie` lines, as HTTP/2 splits them), and every response header line is
kept, so several `Set-Cookie` lines stay several. Redirects are never
followed. The certificate is not verified: the probe judges the gate, not
the certificate, and sends nothing secret.

`python -m boxmunge.identity.gate_probe_http <address> <port>` reads a JSON
list of requests on stdin and writes the JSON list of responses: the
throwaway probe runs it inside the throwaway Caddy's network namespace.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import sys
import time
from dataclasses import dataclass

TIMEOUT = 10.0
BODY_LIMIT = 64 * 1024


@dataclass(frozen=True)
class Request:
    host: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    method: str = "GET"

    def to_json(self) -> dict:
        return {"host": self.host, "path": self.path, "method": self.method,
                "headers": [list(h) for h in self.headers]}

    @classmethod
    def from_json(cls, doc: dict) -> Request:
        return cls(doc["host"], doc["path"], tuple((n, v) for n, v in doc["headers"]), doc["method"])


@dataclass(frozen=True)
class Response:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""
    error: str | None = None   # the request did not complete: why

    def header(self, name: str) -> str | None:
        """The first value of `name` (case-insensitive), or None."""
        values = self.all(name)
        return values[0] if values else None

    def all(self, name: str) -> list[str]:
        return [v for n, v in self.headers if n.lower() == name.lower()]

    def to_json(self) -> dict:
        return {"status": self.status, "headers": [list(h) for h in self.headers],
                "body": self.body, "error": self.error}

    @classmethod
    def from_json(cls, doc: dict) -> Response:
        return cls(doc["status"], tuple((n, v) for n, v in doc["headers"]), doc["body"], doc["error"])


def _context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send(address: str, port: int, req: Request, timeout: float = TIMEOUT) -> Response:
    """One request; a connection or TLS failure is a Response with `error`."""
    try:
        raw = socket.create_connection((address, port), timeout=timeout)
        sock = _context().wrap_socket(raw, server_hostname=req.host)
    except (OSError, ssl.SSLError) as e:
        return Response(0, error=f"no TLS connection to {address}:{port} for {req.host}: {e}")
    conn = http.client.HTTPConnection(address, port, timeout=timeout)
    conn.sock = sock
    try:
        conn.putrequest(req.method, req.path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", req.host)
        for name, value in req.headers:
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(BODY_LIMIT).decode("utf-8", "replace")
        return Response(resp.status, tuple(resp.getheaders()), body)
    except (OSError, http.client.HTTPException) as e:
        return Response(0, error=f"request to {req.host}{req.path} failed: {e}")
    finally:
        conn.close()


def send_all(address: str, port: int, reqs: list[Request], *, ready_wait: float = 0.0) -> list[Response]:
    """Each request in turn. With `ready_wait`, a request that cannot
    connect is retried until that many seconds after the start (a listener
    still starting, a certificate still being made)."""
    out: list[Response] = []
    deadline = time.monotonic() + ready_wait
    for req in reqs:
        resp = send(address, port, req)
        while resp.error and time.monotonic() < deadline:
            time.sleep(1.0)
            resp = send(address, port, req)
        out.append(resp)
    return out


def main(argv: list[str]) -> int:
    address, port, wait = argv[0], int(argv[1]), float(argv[2])
    reqs = [Request.from_json(d) for d in json.load(sys.stdin)]
    json.dump([r.to_json() for r in send_all(address, port, reqs, ready_wait=wait)], sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
