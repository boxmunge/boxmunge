# SPDX-License-Identifier: Apache-2.0
"""The reference preview uses a bounded same-origin, fixed observe adapter."""
import json
import socket
import socketserver
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest

from plugins import dev_server as dev
from boxmunge.api.apid import build_dev_app
from boxmunge.api.dev.fixture import make_fixture
from tests.api.unix_http import UnixHTTPConnection, serving
from tests.userns_helpers import ready_dev_box


@pytest.mark.parametrize("target", ["/api/actions/project.deploy", "/api/project?project=../other",
    "/api/project?project=myapp&project=other", "/api/status?action=project.deploy",
    "/api/events?id=../../state", "/api/status?url=https://example.com"])
def test_preview_has_no_arbitrary_action_or_url_passthrough(target):
    with pytest.raises(ValueError):
        dev.route_api(target)


class UnixPreview(dev.DevServer):
    address_family = socket.AF_UNIX
    server_bind = socketserver.UnixStreamServer.server_bind

    def __init__(self, path, assets, api):
        self.assets, self.api_socket = assets, api
        self.slots = threading.BoundedSemaphore(12)
        self.streams, self.stream_lock = set(), threading.Lock()
        self.closing = threading.Event()
        self.host, self.origin = "127.0.0.1:47479", "http://127.0.0.1:47479"
        socketserver.ThreadingUnixStreamServer.__init__(self, str(path), dev.Handler)


@contextmanager
def preview(tmp_path, plugin="dashboard-starter"):
    # The platform test helper keeps AF_UNIX names below macOS's short limit.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="bm-ui-", dir="/tmp") as directory:
        api, ui = Path(directory) / "a", Path(directory) / "u"
        fixture = make_fixture(tmp_path / "fixture")
        with serving(build_dev_app(fixture.root, "dashboard"), api):
            assets = Path(__file__).resolve().parents[1] / "plugins" / plugin
            server = UnixPreview(ui, assets, api)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield ui, server
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


def fetch(path, server, target, *, method="GET", headers=None):
    connection = UnixHTTPConnection(path)
    # HTTPConnection adds its own Host unless putrequest explicitly skips it.
    connection.putrequest(method, target, skip_host=True)
    connection.putheader("Host", (headers or {}).get("Host", server.host))
    for key, value in (headers or {}).items():
        if key != "Host":
            connection.putheader(key, value)
    connection.endheaders()
    response = connection.getresponse()
    data = response.read() if response.getheader("Content-Type") != "text/event-stream" else response.readline()
    connection.close()
    return response.status, response.getheaders(), data


def test_fixture_adapter_and_both_static_plugins(tmp_path):
    for plugin in ("badge", "dashboard-starter"):
        with preview(tmp_path / plugin, plugin) as (path, server):
            status, headers, body = fetch(path, server, "/")
            assert status == 200 and b"<title>" in body
            assert "script-src 'self'" in dict(headers)["Content-Security-Policy"]
            status, _, body = fetch(path, server, "/api/status")
            assert status == 200 and len(json.loads(body)["data"]["projects"]) == 5
            assert fetch(path, server, "/api/status", method="POST")[0] == 405
            assert fetch(path, server, "/api/live")[0] == 200


@pytest.mark.parametrize("headers", [{"Host": "evil.example.com"},
    {"Origin": "https://evil.example.com"}, {"Sec-Fetch-Site": "cross-site"}])
def test_cross_origin_and_rebinding_refused_before_data(tmp_path, headers):
    with preview(tmp_path) as (path, server):
        status, _, body = fetch(path, server, "/api/status", headers=headers)
        assert status == 403 and b"cross-origin" in body


def test_preview_shutdown_interrupts_an_open_upstream_stream(tmp_path, monkeypatch):
    finished = threading.Event()
    original = dev.Handler._stream
    def tracking(self, parsed):
        try:
            return original(self, parsed)
        finally:
            finished.set()
    monkeypatch.setattr(dev.Handler, "_stream", tracking)
    with preview(tmp_path) as (path, server):
        connection = UnixHTTPConnection(path)
        connection.putrequest("GET", "/api/live", skip_host=True)
        connection.putheader("Host", server.host)
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 200
        assert response.readline().startswith(b"retry:")
        server.shutdown()
        server.server_close()
        assert finished.wait(1), "preview left an upstream SSE reader behind after shutdown"
        response.close()
        connection.close()


def test_control_routes_are_fixed_and_fixture_confirmation_is_local_only():
    from plugins.routes import post_route
    for path, body in [("/api/app-action", {"project": "shop", "name": "increment", "arguments": "{}", "risk": "low"}),
        ("/api/platform-action", {"project": "shop", "action": "project.recover"}),
        ("/api/approval", {"action": "supply_chain.trust_host", "params": {}}),
        ("/api/fixture-confirm", {"approval_id": "01J" + "A" * 23})]:
        with pytest.raises(ValueError):
            post_route(path, body, fixture=False)
    assert post_route("/api/app-action", {"project": "shop", "name": "increment", "arguments": "{}"}, fixture=False) == (
        "/v1/actions/app.action", {"params": {"project": "shop", "name": "increment", "arguments": "{}"}})


def test_fixture_control_adapter_runs_real_job_and_refuses_cross_origin(tmp_path, monkeypatch):
    import tempfile
    import time
    with tempfile.TemporaryDirectory(prefix="bm-ui-", dir="/tmp") as directory:
        api, ui = Path(directory) / "a", Path(directory) / "u"
        fixture = make_fixture(tmp_path / "fixture")
        ready_dev_box(fixture, monkeypatch)
        app = build_dev_app(fixture.root, "dashboard", controls=True)
        with serving(app, api):
            assets = Path("plugins/dashboard-starter").resolve()
            server = UnixPreview(ui, assets, api)
            server.fixture_controls = True
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
            thread.start()
            def call(path, body, origin=None):
                conn = UnixHTTPConnection(ui)
                conn.putrequest("POST", path, skip_host=True)
                raw = json.dumps(body).encode()
                for name, value in {"Host": server.host, "Origin": origin or server.origin, "Content-Type": "application/json", "Content-Length": str(len(raw))}.items():
                    conn.putheader(name, value)
                conn.endheaders(raw)
                response = conn.getresponse()
                result = json.loads(response.read())
                conn.close()
                return response.status, result
            try:
                params = {"project": "shop", "name": "reset", "arguments": '{"amount":1}'}
                assert call("/api/approval", {"action": "app.action", "params": params}, "https://evil.example")[0] == 403
                status, response = call("/api/approval", {"action": "app.action", "params": params})
                assert status == 200, response
                identifier = response["data"]["approval_id"]
                assert response["data"]["approve_url"] == "/fixture-approve/" + identifier
                assert fetch(ui, server, "/fixture-approve/" + identifier)[0] == 200
                assert fetch(ui, server, "/api/fixture-plan?approval_id=" + identifier)[0] == 200
                assert call("/api/fixture-confirm", {"approval_id": identifier})[0] == 200
                status, response = call("/api/app-action", {**params, "approval_id": identifier})
                assert status == 200, response
                job = response["data"]["id"]
                until = time.monotonic() + 2
                while time.monotonic() < until:
                    result = app.handle("GET", "/v1/jobs/" + job, None)[1]["data"]
                    if result["state"] in ("failed", "succeeded"):
                        break
                    time.sleep(.01)
                assert result["state"] == "succeeded", result
                assert fetch(ui, server, "/api/job-stream?id=" + job)[0] == 200
            finally:
                server.shutdown()
                server.server_close()
                thread.join(2)


def test_stream_adapters_allow_at_least_five_minutes_of_idle_body_time():
    from boxmunge.api.local_stream import STREAM_IDLE_TIMEOUT
    assert dev.STREAM_IDLE_TIMEOUT >= 300
    assert STREAM_IDLE_TIMEOUT >= 300
