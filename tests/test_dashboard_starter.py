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
