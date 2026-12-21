# SPDX-License-Identifier: Apache-2.0
"""Cold asset loads wait for browser capacity; only safe reads retry apid."""
import http.client
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins import dev_server as dev
from plugins.server import PluginServer


def test_refusal_never_waits_for_a_client_that_does_not_read(monkeypatch):
    server = object.__new__(dev.DevServer)
    server.slots = threading.BoundedSemaphore(1)
    server.slots.acquire()
    monkeypatch.setattr(dev, "ACCEPT_WAIT", 0)
    request, peer = socket.socketpair()
    try:
        request.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        request.setblocking(False)
        while True:
            try:
                request.send(b"x" * 4096)
            except BlockingIOError:
                break
        started = time.monotonic()
        server.process_request(request, ("127.0.0.1", 0))
        assert time.monotonic() - started < .25
        assert request.fileno() == -1
    finally:
        request.close()
        peer.close()


@pytest.mark.parametrize("installed", [False, True], ids=["preview", "installed"])
def test_cold_load_thirty_static_gets_all_succeed(tmp_path, monkeypatch, installed):
    assets = Path(__file__).resolve().parents[1] / "plugins" / "dashboard-starter"
    if installed:
        server = PluginServer(assets, tmp_path / "unused", "dashboard.example", ("127.0.0.1", 0))
    else:
        server = dev.DevServer(0, assets, tmp_path / "unused")
    original = dev.Handler._asset

    def cold_asset(self, filename, content_type):
        time.sleep(0.25)  # keep the first wave in flight while cold disk reads finish
        return original(self, filename, content_type)

    monkeypatch.setattr(dev.Handler, "_asset", cold_asset)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    ready = threading.Barrier(30)

    def get_asset(index):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        try:
            ready.wait(timeout=5)
            target = ("/core.js", "/app.css", "/tokens.css", "/layout.js", "/main.js")[index % 5]
            connection.request("GET", target, headers={"Host": server.host})
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    try:
        with ThreadPoolExecutor(30) as pool:
            statuses = list(pool.map(get_asset, range(30)))
        assert statuses == [200] * 30, statuses
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cold_load_thirty_http_socketpairs_wait_for_accept_capacity(monkeypatch):
    # Exercise actual HTTP handlers and the serial accept dispatcher without
    # binding a port, so this also runs in sandboxes that forbid listen sockets.
    server = object.__new__(dev.DevServer)
    server.assets = Path(__file__).resolve().parents[1] / "plugins" / "dashboard-starter"
    server.slots = threading.BoundedSemaphore(dev.ACCEPT_SLOTS)
    server.RequestHandlerClass = dev.Handler
    server.host, server.origin = "dashboard.example", "https://dashboard.example"
    original = dev.Handler._asset

    def cold_asset(self, filename, content_type):
        time.sleep(0.25)
        return original(self, filename, content_type)

    monkeypatch.setattr(dev.Handler, "_asset", cold_asset)
    pairs = [socket.socketpair() for _ in range(30)]

    def get_asset(peer):
        peer.settimeout(5)
        peer.sendall(b"GET /core.js HTTP/1.1\r\nHost: dashboard.example\r\n\r\n")
        response = http.client.HTTPResponse(peer)
        response.begin()
        response.read()
        return response.status

    try:
        with ThreadPoolExecutor(30) as pool:
            responses = [pool.submit(get_asset, peer) for peer, _ in pairs]
            for _, request in pairs:
                server.process_request(request, ("127.0.0.1", 0))
            assert [response.result() for response in responses] == [200] * 30
        assert server.request_queue_size == 128
    finally:
        server._threads.join()
        for pair in pairs:
            for peer in pair:
                peer.close()


def test_read_retries_once_but_actions_approvals_sessions_and_controls_do_not(monkeypatch):
    handler = object.__new__(dev.Handler)
    handler.server = SimpleNamespace(api_socket=Path("unused"), budget=dev.Budget())
    busy = (503, {"ok": False, "error": {"code": "unavailable", "message": "Try later."}})
    success = (200, {"ok": True, "data": {}})
    responses, calls, sleeps = [busy, success], [], []

    def relay(path, method, target, params=None, **kwargs):
        calls.append((method, target, params, kwargs))
        return responses.pop(0)

    monkeypatch.setattr(dev, "relay_api", relay)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    assert handler._request_api("GET", "/v1/apps/shop/data/stats", lane="read") == success
    assert len(calls) == 2 and calls[0] == calls[1]
    assert sleeps == [0.05]

    # A second refusal reaches the browser; no third attempt is made.
    responses[:] = [busy, busy]
    calls.clear()
    assert handler._request_api("GET", "/v1/actions", lane="read") == busy
    assert len(calls) == 2 and responses == []

    for method, target, lane, refusal in [
        ("POST", "/v1/actions/project.pause", "control", busy),
        ("POST", "/v1/actions/status.get", "read", busy),
        ("GET", "/v1/actions/project.pause", "read", busy),
        ("POST", "/v1/approvals", "control", busy),
        ("GET", "/v1/approvals", "read", busy),
        ("GET", "/v1/approvals/queued", "read", busy),
        ("POST", "/v1/session", "control", busy),
        ("GET", "/v1/ui", "control", busy),
        ("GET", "/v1/ui", "read", (503, {"ok": False, "error": {"code": "other"}})),
        ("GET", "/v1/ui", "read", (502, busy[1])),
    ]:
        calls.clear()
        sleeps.clear()
        responses[:] = [refusal, success]
        assert handler._request_api(method, target, lane=lane) == refusal
        assert len(calls) == 1 and responses == [success], (method, target, lane)
        assert sleeps == []


def test_a_slow_settings_probe_never_holds_the_control_lane():
    from plugins import routes
    assert set(routes.SLOW_CONTROLS) <= routes.POST_ROUTES
    # Each waits on the outside world: a storage probe, or a Pushover send
    # (test-alerts, and set-alerts, which sends one under the settings lock).
    assert {"/api/settings/set-offsite", "/api/settings/test-alerts",
            "/api/settings/set-alerts"} <= set(routes.SLOW_CONTROLS)
    assert (dev.READ_LANE, dev.CONTROL_LANE, dev.WALL_LANE) == (2, 1, 1)
    budget = dev.Budget()
    with budget.lane("probe"):
        with pytest.raises(dev.Busy, match="already running"):
            with budget.lane("probe"):
                pass
        with budget.lane("control"):   # an approval goes straight through
            with budget.lane("read"):  # and a read still has its slot
                pass
    with budget.lane("probe"):
        pass
