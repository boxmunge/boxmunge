# SPDX-License-Identifier: Apache-2.0
"""The forward-auth listener stays available while body capacity is busy."""
import http.client
import socket
import threading
import time
from contextlib import ExitStack

from gate.app import Server
from tests.test_gate import KEY, TOKEN, Gate, headers


def test_body_deadline_and_independent_forward_auth_listener():
    gate = Gate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                lambda *args: {"plugin": "dashboard"}, KEY, TOKEN)
    with ExitStack() as cleanup:
        main = cleanup.enter_context(Server(("127.0.0.1", 0), gate))
        forward = cleanup.enter_context(Server(("127.0.0.1", 0), gate, forward_only=True))
        for server in (main, forward):
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            cleanup.callback(worker.join, 3)
            cleanup.callback(server.shutdown)
        pending = []
        for _ in range(4):
            sock = cleanup.enter_context(socket.create_connection(main.server_address, timeout=3))
            sock.sendall(b"POST /api/login.start HTTP/1.1\r\nHost: auth.example.com\r\nContent-Length: 100\r\n\r\n")
            pending.append(sock)
        until = time.monotonic() + 1
        while main.body_slots._value != 0 and time.monotonic() < until:
            threading.Event().wait(.01)
        assert main.body_slots._value == 0
        client = http.client.HTTPConnection(*main.server_address, timeout=1)
        cleanup.callback(client.close)
        client.request("POST", "/api/login.start", b"{}", {"Host": "auth.example.com"})
        assert client.getresponse().status == 503
        client = http.client.HTTPConnection(*forward.server_address, timeout=1)
        cleanup.callback(client.close)
        client.request("GET", "/forward-auth", headers={**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=" + "s" * 43})
        assert client.getresponse().status == 200
        for sock in pending:
            assert b"400" in sock.recv(1024)
