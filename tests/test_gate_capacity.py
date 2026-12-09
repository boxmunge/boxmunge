# SPDX-License-Identifier: Apache-2.0
"""The forward-auth listener stays available while body capacity is busy."""
import http.client
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import pytest

from gate.app import Server, UpstreamBusy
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


@pytest.mark.parametrize("held", ["login.start", "session.check"])
def test_apid_capacity_is_reserved_between_forward_auth_and_ceremonies(held):
    entered, release = threading.Barrier(9), threading.Event()
    def apid(operation, params):
        if operation == held:
            entered.wait(timeout=5)
            assert release.wait(5)
        return {"plugin": "dashboard", "id": "challenge"}
    gate = Gate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                apid, KEY, TOKEN)
    with ThreadPoolExecutor(max_workers=8) as pool:
        requests = [pool.submit(gate._apid, held, {}) for _ in range(8)]
        try:
            entered.wait(timeout=5)
            with pytest.raises(UpstreamBusy, match="capacity"):
                gate._apid(held, {})
            if held == "login.start":
                request = {**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=" + "s" * 43}
                assert gate.handle("GET", "/forward-auth", request, b"")[0] == 200
            else:
                assert gate.handle("POST", "/api/login.start", headers(csrf=True),
                                   b'{"host":"ui.example.com","nonce_hash":"binding"}')[0] == 200
        finally:
            release.set()
        for request in requests:
            request.result(timeout=5)
    # Every exit path returns its allocation.
    assert gate.auth_slots._value == 8 and gate.ceremony_slots._value == 8


@pytest.mark.parametrize("operation", ["login.start", "session.check"])
@pytest.mark.parametrize("error", [OSError, ValueError])
def test_apid_failures_return_upstream_capacity(operation, error):
    def apid(*args):
        raise error("injected failure")
    gate = Gate({"auth_host": "auth.example.com", "hosts": {}}, apid, KEY, TOKEN)
    for _ in range(12):
        with pytest.raises(error, match="injected failure"):
            gate._apid(operation, {})
    assert gate.auth_slots._value == 8 and gate.ceremony_slots._value == 8
