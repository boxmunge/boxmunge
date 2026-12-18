# SPDX-License-Identifier: Apache-2.0
"""The reference preview uses a bounded same-origin, fixed observe adapter."""
import io
import json
import socket
import socketserver
import threading
from contextlib import contextmanager
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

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
        self.slots = threading.BoundedSemaphore(dev.ACCEPT_SLOTS)
        self.budget = dev.Budget()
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
            status, _, body = fetch(path, server, "/api/metrics?limit=5")
            assert status == 200 and json.loads(body)["data"]["interval_s"] == 2
            assert fetch(path, server, "/api/live?metrics=1")[0] == 200
            assert fetch(path, server, "/api/live?other=1")[0] == 400


@pytest.mark.parametrize("headers", [{"Host": "evil.example.com"},
    {"Origin": "https://evil.example.com"}, {"Sec-Fetch-Site": "cross-site"}])
def test_cross_origin_and_rebinding_refused_before_data(tmp_path, headers):
    with preview(tmp_path) as (path, server):
        status, _, body = fetch(path, server, "/api/status", headers=headers)
        assert status == 403 and b"cross-origin" in body


def handler_request(target, headers, *, plugin="dashboard-starter", controls=False, method="GET"):
    handler = object.__new__(dev.Handler)
    handler.server = SimpleNamespace(
        host="dashboard.example", origin="https://dashboard.example",
        assets=Path(__file__).resolve().parents[1] / "plugins" / plugin,
        fixture_controls=controls)
    handler.path, handler.headers, handler.wfile = target, Message(), io.BytesIO()
    handler.rfile, handler.command = io.BytesIO(b"{}"), method
    handler.headers["Host"] = handler.server.host
    for name, value in headers.items():
        if name == "Host":
            handler.headers.replace_header(name, value)
        else:
            handler.headers[name] = value
    statuses, response_headers = [], {}
    handler.send_response = statuses.append
    handler.send_header = response_headers.__setitem__
    handler.end_headers = lambda: None
    getattr(handler, "do_" + method)()
    assert len(statuses) == 1
    return statuses[0], response_headers, handler.wfile.getvalue()


@pytest.mark.parametrize("plugin", ["dashboard-starter", "badge"])
@pytest.mark.parametrize("site", ["same-site", "cross-site", "same-origin", "none", "other"])
def test_document_navigation_to_approval_return_serves_html(plugin, site):
    status, headers, body = handler_request("/", {
        "Sec-Fetch-Site": site, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    }, plugin=plugin)
    assert status == 200
    assert headers["Content-Type"] == "text/html; charset=utf-8"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert body == (Path(__file__).resolve().parents[1] / "plugins" / plugin / "index.html").read_bytes()


@pytest.mark.parametrize("site", ["same-site", "cross-site"])
def test_document_navigation_to_fixture_approval_serves_html(site):
    status, headers, body = handler_request("/fixture-approve/" + "01J" + "A" * 23, {
        "Sec-Fetch-Site": site, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
    }, controls=True)
    assert status == 200 and headers["Content-Type"].startswith("text/html")
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert b"<title>" in body


@pytest.mark.parametrize("site", ["same-site", "cross-site"])
@pytest.mark.parametrize("target,mode,dest,extra", [
    ("/api/catalog", "cors", "empty", {}),
    ("/api/catalog", "same-origin", "empty", {}),
    ("/api/catalog", "navigate", "document", {}),
    ("/api/live", "navigate", "document", {}),
    ("/api/job-stream?id=" + "01J" + "A" * 23, "navigate", "document", {}),
    ("/app.js", "cors", "script", {}),
    ("/app.js", "navigate", "document", {}),
    ("/panels/jobs.js", "navigate", "document", {}),
    ("/", "cors", "document", {}),
    ("/", "navigate", "iframe", {}),
    ("/", "", "", {}),
    ("/", "navigate", "document", {"Host": "evil.example"}),
    ("/", "navigate", "document", {"Origin": "https://auth.example"}),
    ("/index.html", "navigate", "document", {}),
    ("/fixture-approve/" + "01J" + "A" * 23, "navigate", "document", {}),
])
def test_document_navigation_keeps_other_requests_refused(site, target, mode, dest, extra):
    status, headers, body = handler_request(target, {
        "Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest, **extra,
    })
    assert status == 403 and headers["Content-Type"] == "application/json"
    assert json.loads(body) == {"ok": False, "error": {"message":
        "Open https://dashboard.example directly; cross-origin fixture access is refused."}}


@pytest.mark.parametrize("target,expected,message", [
    ("/", 405, "Controls are disabled. Use the explicit fixture controls demo or install the plugin behind the gate."),
    ("/fixture-approve/" + "01J" + "A" * 23, 405,
     "Controls are disabled. Use the explicit fixture controls demo or install the plugin behind the gate."),
    ("/api/approval", 403, "Open this dashboard directly; cross-origin actions are refused."),
])
def test_document_navigation_does_not_allow_cross_site_post(target, expected, message):
    status, headers, body = handler_request(target, {
        "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
        "Origin": "https://dashboard.example", "Content-Type": "application/json", "Content-Length": "2",
    }, controls=True, method="POST")
    assert status == expected and headers["Content-Type"] == "application/json"
    assert json.loads(body) == {"ok": False, "error": {"message": message}}


def test_document_navigation_head_is_unsupported():
    output = io.BytesIO()
    request = SimpleNamespace(
        makefile=lambda *args: io.BytesIO(
            b"HEAD / HTTP/1.0\r\nHost: dashboard.example\r\nSec-Fetch-Site: cross-site\r\n"
            b"Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n\r\n"),
        settimeout=lambda timeout: None, sendall=output.write)
    dev.Handler(request, ("127.0.0.1", 1), SimpleNamespace())
    response, body = output.getvalue().split(b"\r\n\r\n", 1)
    assert response.startswith(b"HTTP/1.0 501 Unsupported method ('HEAD')\r\n")
    assert body == b""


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
            assets = Path(__file__).resolve().parents[1] / "plugins" / "dashboard-starter"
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
                status, refused = call("/api/approval", {"action": "app.action", "params": params}, "https://evil.example")
                assert status == 403 and "cross-origin actions are refused" in refused["error"]["message"]
                # A body larger than the socket buffer must still get the refusal, not a reset.
                status, refused = call("/api/approval", {"action": "app.action", "params": params,
                                                         "pad": "x" * 60000}, "https://evil.example")
                assert status == 403 and "cross-origin actions are refused" in refused["error"]["message"]
                status, response = call("/api/approval", {"action": "app.action", "params": params})
                assert status == 200, response
                identifier = response["data"]["approval_id"]
                assert response["data"]["approve_url"] == "/fixture-approve/" + identifier
                assert fetch(ui, server, "/fixture-approve/" + identifier)[0] == 200
                assert fetch(ui, server, "/api/fixture-plan?approval_id=" + identifier)[0] == 200
                assert call("/api/fixture-confirm", {"approval_id": identifier})[0] == 200
                status, response = call("/api/app-action", {**params, "approval_id": identifier})
                assert status == 202, response  # apid's queued-job status, relayed unchanged
                job = response["data"]["id"]
                until = time.monotonic() + 2
                while time.monotonic() < until:
                    result = app.handle("GET", "/v1/jobs/" + job, None)[1]["data"]
                    if result["state"] in ("failed", "succeeded"):
                        break
                    time.sleep(.01)
                assert result["state"] == "succeeded", result
                status, _, response = fetch(ui, server, "/api/job-stream?id=" + job)
                assert status == 502
                assert "job.events is unavailable to plugins" in json.loads(response)["error"]["message"]
            finally:
                server.shutdown()
                server.server_close()
                thread.join(2)


def test_stream_adapters_allow_at_least_five_minutes_of_idle_body_time():
    from boxmunge.api.local_stream import STREAM_IDLE_TIMEOUT
    assert dev.STREAM_IDLE_TIMEOUT >= 300
    assert STREAM_IDLE_TIMEOUT >= 300


@pytest.mark.parametrize("arguments,cursor", [('{"site":"a & b/é"}', "page?2&next"), ('{}', None)])
def test_data_adapter_forwards_arguments_and_cursor_once(tmp_path, monkeypatch, arguments, cursor):
    from urllib.parse import parse_qs, urlencode, urlsplit
    seen = []
    def request(path, method, target, params=None, **kwargs):
        seen.append((method, target))
        return 200, {"ok": True, "data": {"json": "{}"}}
    with preview(tmp_path) as (path, server):
        monkeypatch.setattr(dev, "relay_api", request)
        fields = {"project": "shop", "name": "stats", "arguments": arguments}
        if cursor is not None:
            fields["cursor"] = cursor
        status, _, _ = fetch(path, server, "/api/app-data?" + urlencode(fields))
        assert status == 200
    assert len(seen) == 1 and seen[0][0] == "GET"
    target = urlsplit(seen[0][1])
    assert target.path == "/v1/apps/shop/data/stats"
    expected = {"arguments": [arguments]}
    if cursor is not None:
        expected["cursor"] = [cursor]
    assert parse_qs(target.query) == expected


@pytest.mark.parametrize("production", [False, True])
@pytest.mark.parametrize("target", ["/api/catalog", "/api/live"])
def test_unreachable_api_has_mode_specific_recovery(tmp_path, production, target):
    with preview(tmp_path) as (path, server):
        server.production = production
        server.api_socket = path.with_name("absent")
        status, _, body = fetch(path, server, target)
        assert status == 502
        message = json.loads(body)["error"]["message"]
        if production:
            assert "plugin list" in message and "plugin heal" in message
            assert "--dev" not in message and "fixture" not in message
        else:
            assert "boxmunge-apid --dev" in message


@pytest.mark.parametrize("production", [False, True])
def test_stream_refusal_keeps_bounded_upstream_reason(tmp_path, production):
    class RefusingApp:
        def event_stream(self, target, last_ids):
            from boxmunge.api.result import ActionError, ErrorCode
            raise ActionError(ErrorCode.FORBIDDEN, "The plugin has no stream grant. " + "x" * 700)
    with preview(tmp_path) as (path, server):
        api = path.with_name("r")
        server.production, server.api_socket = production, api
        with serving(RefusingApp(), api):
            status, _, body = fetch(path, server, "/api/live")
        assert status == 502
        message = json.loads(body)["error"]["message"]
        assert "HTTP 403" in message and "The plugin has no stream grant" in message
        assert len(message) < 850
        assert ("plugin heal" in message) == production
        assert ("--dev" in message) != production


@pytest.mark.parametrize("target", ["/api/live", "/api/job-stream?id=" + "01J" + "A" * 23])
def test_invalid_resume_cursor_names_current_event_stream(tmp_path, target):
    with preview(tmp_path) as (path, server):
        status, _, body = fetch(path, server, target, headers={"Last-Event-ID": "wrong"})
        assert status == 400
        assert json.loads(body)["error"]["message"] == (
            "Invalid Last-Event-ID; reopen this event stream without that header.")
