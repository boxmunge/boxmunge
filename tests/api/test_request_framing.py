# SPDX-License-Identifier: Apache-2.0
"""Exercise HTTP framing without needing permission to bind a socket."""
import io
import json
from types import SimpleNamespace

import pytest

from boxmunge.api.server import _RequestHandler


class Connection:
    def __init__(self, request):
        self.input = io.BytesIO(request)
        self.output = io.BytesIO()

    def settimeout(self, timeout):
        pass

    def makefile(self, mode, buffering):
        return self.input

    def sendall(self, data):
        self.output.write(data)


def exchange(request):
    calls = []

    def handle(method, path, body, connection):
        calls.append((method, path, body))
        return 200, {"ok": True}

    connection = Connection(request)
    app = SimpleNamespace(handle_connection=handle)
    _RequestHandler(connection, "unix", SimpleNamespace(app=app, access_log=False))
    return connection.output.getvalue(), calls


@pytest.mark.parametrize("wire,status", [
    (b"GET /v1/actions HTTP/1.1\r\n", 400),
    (b"GET /v1/actions HTTP/1.1\r\nHost:", 400),
    (b"GET /v1/actions HTTP/1.1\r\nHost: x\r\n", 400),
    (b"POST /v1/actions/status.get HTTP/1.1\r\nContent-Length: 100\r\n\r\n"
     b'{"params": {}}', 408),
])
def test_eof_before_request_completion_is_refused(wire, status):
    response, calls = exchange(wire)
    head, _, body = response.partition(b"\r\n\r\n")
    assert int(head.split(b" ", 2)[1]) == status
    assert b"Connection: close" in head
    assert json.loads(body)["ok"] is False
    assert calls == []


def test_complete_headers_and_body_preserve_keepalive():
    response, calls = exchange(
        b"GET /v1/actions HTTP/1.1\r\nHost: x\r\n\r\n"
        b"POST /v1/actions/status.get HTTP/1.1\r\nHost: x\r\n"
        b"Content-Length: 14\r\nConnection: close\r\n\r\n"
        b'{"params": {}}')
    assert response.count(b"HTTP/1.1 200 OK\r\n") == 2
    assert calls == [("GET", "/v1/actions", None),
                     ("POST", "/v1/actions/status.get", b'{"params": {}}')]
