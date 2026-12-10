# SPDX-License-Identifier: Apache-2.0
"""Opaque pages survive the signed socket and browser adapter unchanged."""
import copy
import json
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
import yaml

from boxmunge.admin_manifest import contract
from boxmunge.api.result import ActionError
from boxmunge.app_bridge import AppRelay
from tests.test_app_bridge import MANIFEST, keys as keys_fixture
from tests.userns_helpers import S, ready_dev_box
from tests.api.test_plugin_authorization import PLUGIN


keys = keys_fixture


@pytest.mark.parametrize("cursor", ["", "a+/= %&? café 🦊", "é" * 256])
def test_cursor_is_opaque_and_signed_verbatim(paths, keys, cursor):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    calls = []
    class Transport:
        def request(self, path, uid, gid, method, target, body, headers, timeout, cap):
            calls.append(target)
            assert parse_qs(urlsplit(target).query, keep_blank_values=True)["cursor"] == [cursor]
            from boxmunge_admin import verify_request
            from boxmunge_admin.verify import decode
            public = keys.public("myapp")
            verify_request(method, target, body, headers, audience=public["project"],
                           keys={public["keys"][0]["id"]: decode(public["keys"][0]["public"], 32)},
                           claim_nonce=lambda *a: True)
            return json.dumps({"items": [1, 2], "next_cursor": cursor}).encode()
    relay = AppRelay(paths, S, keys=keys, transport=Transport())
    result = relay.data({"project": "myapp", "name": "stats", "cursor": cursor}, PLUGIN)
    assert result["next_cursor"] == cursor and json.loads(result["json"])["items"] == [1, 2]
    assert calls == ["/admin/stats?" + urlencode({"cursor": cursor})]


@pytest.mark.parametrize("cursor", ["é" * 257, "a" * 513, None, 7, "\ud800"])
def test_invalid_cursor_is_refused_before_contacting_the_app(paths, keys, cursor):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    class Transport:
        def request(self, *a):
            pytest.fail("invalid cursor reached the app")
    with pytest.raises(ActionError) as error:
        AppRelay(paths, S, keys=keys, transport=Transport()).data(
            {"project": "myapp", "name": "stats", "cursor": cursor}, PLUGIN)
    assert error.value.code.value == "invalid_params"


@pytest.mark.parametrize("value", ["é" * 257, None, 1])
def test_invalid_next_cursor_is_an_app_response_error(paths, keys, value):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    class Transport:
        def request(self, *a):
            return json.dumps({"next_cursor": value}).encode()
    with pytest.raises(ActionError, match="pagination cursor"):
        AppRelay(paths, S, keys=keys, transport=Transport()).data({"project": "myapp", "name": "stats"}, PLUGIN)


def test_one_mebibyte_is_allowed_but_default_stays_64_kib():
    doc = copy.deepcopy(MANIFEST)
    assert contract(doc)["data"]["stats"]["max_bytes"] == 65536
    doc["admin"]["data"]["stats"]["max_bytes"] = 1048576
    assert contract(doc)["data"]["stats"]["max_bytes"] == 1048576
    doc["admin"]["data"]["stats"]["max_bytes"] += 1
    with pytest.raises(ValueError, match="1048576"):
        contract(doc)


def test_browser_adapter_round_trips_opaque_pages(tmp_path, monkeypatch):
    from plugins import dev_server as dev
    from boxmunge.api.apid import build_dev_app
    from boxmunge.api.dev.fixture import make_fixture
    from tests.test_dashboard_starter import UnixPreview, fetch
    from tests.api.unix_http import serving
    from pathlib import Path
    import tempfile
    import threading
    fixture = make_fixture(tmp_path / "fixture")
    ready_dev_box(fixture, monkeypatch)
    app = build_dev_app(fixture.root, "dashboard", controls=True)
    class Relay:
        def data(self, params, principal):
            assert params == {"project": "shop", "name": "stats", "cursor": "next+/é &=?"}
            return {"json": '{"items":[3]}', "next_cursor": "last/ 🦊"}
    monkeypatch.setattr(app._invoker, "_app_relay", Relay())
    with tempfile.TemporaryDirectory(prefix="bm-page-", dir="/tmp") as directory:
        api, ui = Path(directory) / "a", Path(directory) / "u"
        with serving(app, api):
            server = UnixPreview(ui, Path("plugins/dashboard-starter").resolve(), api)
            server.fixture_controls = True
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
            thread.start()
            try:
                status, _, raw = fetch(ui, server, "/api/app-data?" + urlencode({"project": "shop", "name": "stats", "cursor": "next+/é &=?"}))
                doc = json.loads(raw)
                assert status == 200, doc
                assert doc["data"]["next_cursor"] == "last/ 🦊"
                assert fetch(ui, server, "/api/app-data?project=shop&name=stats&cursor=a&cursor=b")[0] == 400
            finally:
                server.shutdown()
                server.server_close()
                thread.join(2)
    assert dev.MAX_RESPONSE >= 8 * 1024**2


@pytest.mark.parametrize("extra", [0, 1])
def test_real_transport_one_mebibyte_boundary(monkeypatch, extra):
    import socket
    import threading
    from boxmunge.app_transport import TransportError, UnixTransport
    cap = 1024**2
    body = b'{"text":"' + b"x" * (cap - 11 + extra) + b'"}'
    assert len(body) == cap + extra
    left, right = socket.socketpair()
    monkeypatch.setattr("boxmunge.app_transport.connect", lambda *a, **kw: left)
    def serve():
        try:
            right.recv(16384)
            right.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                          str(len(body)).encode() + b"\r\n\r\n" + body)
        finally:
            right.close()
    thread = threading.Thread(target=serve)
    thread.start()
    try:
        if extra:
            with pytest.raises(TransportError, match="size limit"):
                UnixTransport().request("ignored", 1, 1, "GET", "/admin/stats", b"", {}, 2000, cap)
        else:
            assert UnixTransport().request("ignored", 1, 1, "GET", "/admin/stats", b"", {}, 2000, cap) == body
    finally:
        left.close()
        thread.join(2)
    assert not thread.is_alive()


def test_long_data_deadline_is_opt_in_and_actions_stay_bounded():
    doc = copy.deepcopy(MANIFEST)
    assert contract(doc)["data"]["stats"]["timeout_ms"] == 2000
    doc["admin"]["data"]["stats"]["timeout_ms"] = 15000
    assert contract(doc)["data"]["stats"]["timeout_ms"] == 15000
    doc["admin"]["actions"]["refresh"]["timeout_ms"] = 15000
    with pytest.raises(ValueError, match="actions.*5000"):
        contract(doc)
    doc["admin"]["actions"]["refresh"]["timeout_ms"] = 5000
    doc["admin"]["data"]["stats"]["timeout_ms"] = 15001
    with pytest.raises(ValueError, match="data.*15000"):
        contract(doc)


def test_declared_long_deadline_reaches_the_app_transport(paths, keys):
    doc = copy.deepcopy(MANIFEST)
    doc["admin"]["data"]["stats"]["timeout_ms"] = 15000
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(doc))
    calls = []
    class Transport:
        def request(self, path, uid, gid, method, target, body, headers, timeout, cap):
            calls.append(timeout)
            return b'{"complete":true}'
    result = AppRelay(paths, S, keys=keys, transport=Transport()).data({"project": "myapp", "name": "stats"}, PLUGIN)
    assert json.loads(result["json"])["complete"] is True
    assert calls == [15000]
