# SPDX-License-Identifier: Apache-2.0
"""Preview-only capabilities respond without touching installed box services."""
import io
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import pytest

from plugins import dev_server as dev


def request(monkeypatch, target, *, production=False, controls=False):
    handler = object.__new__(dev.Handler)
    handler.path, handler.headers = target, Message()
    handler.server = SimpleNamespace(
        assets=Path("plugins/dashboard-starter"), fixture_controls=controls,
        production=production, dev_gate_origin="http://127.0.0.1:47480")
    handler._allowed = lambda **kwargs: True
    calls, sent = [], []

    def upstream(method, path, **kwargs):
        calls.append((method, path, kwargs))
        return 200, {"ok": True, "data": {"fixture": controls, "auth_origin": None}}

    handler._request_api = upstream
    handler._relay = lambda *args, **kwargs: handler._json(*upstream(*args, **kwargs))
    handler._json = lambda status, document: sent.append((status, document))
    handler.do_GET()
    assert len(sent) == 1
    return sent[0], calls


@pytest.mark.parametrize("controls", [False, True])
def test_preview_lists_only_bundled_themes_without_apid(monkeypatch, controls):
    (status, body), calls = request(monkeypatch, "/api/themes", controls=controls)
    assert status == 200 and body["ok"]
    themes = body["data"]["themes"]
    assert {record["id"] for record in themes} == {"graphite", "fathom", "sodium", "phosphor"}
    assert all(record["builtin"] for record in themes)
    assert not calls


def test_observe_preview_reports_controls_unavailable_without_http_error(monkeypatch):
    (status, body), calls = request(monkeypatch, "/api/ui")
    assert status == 200 and body["ok"] is False
    assert body["error"]["code"] == "unavailable"
    assert "preview" in body["error"]["message"] and "--controls" in body["error"]["message"]
    assert not calls


@pytest.mark.parametrize("target", ["/api/themes?extra=1", "/api/ui?extra=1"])
def test_preview_capabilities_refuse_query_fields(monkeypatch, target):
    (status, body), calls = request(monkeypatch, target)
    assert status == 400 and body["ok"] is False and not calls


@pytest.mark.parametrize("target,upstream", [("/api/themes", "/v1/themes"), ("/api/ui", "/v1/ui")])
def test_installed_capabilities_still_use_apid(monkeypatch, target, upstream):
    (status, body), calls = request(monkeypatch, target, production=True)
    assert status == 200 and body["ok"]
    assert calls == [("GET", upstream, {"lane": "read"})]


def test_controls_preview_keeps_api_configuration_and_test_gate(monkeypatch):
    (status, body), calls = request(monkeypatch, "/api/ui", controls=True)
    assert status == 200 and body["data"]["test_gate"]
    assert body["data"]["auth_origin"] == "http://127.0.0.1:47480"
    assert calls == [("GET", "/v1/ui", {"lane": "read"})]


def test_synthetic_preview_session_is_explicit_test_identity(monkeypatch):
    (status, body), calls = request(monkeypatch, "/api/session", controls=True)
    assert status == 200 and body["data"].get("test_mode") is True
    assert calls == [("GET", "/v1/ui", {"lane": "read"})]


def test_observe_preview_identity_does_not_claim_a_gate_session(monkeypatch):
    (status, body), calls = request(monkeypatch, "/api/session")
    assert status == 200 and body["data"].get("preview") is True
    assert not calls


def test_strict_preview_session_still_consumes_the_gate_proof(monkeypatch):
    from plugins.dev_preview import preview_route
    handler = SimpleNamespace(path="/api/session", server=SimpleNamespace(fixture_controls=True),
                              _request_api=lambda *a, **kw: (200, {"ok": True, "data": {"fixture": True, "strict_proofs": True}}))
    assert preview_route(handler) is False


def test_reused_preview_appearance_failure_has_a_remedy_without_server_paths(monkeypatch):
    from plugins.dev_preview import preview_route
    sent = []
    handler = SimpleNamespace(path="/api/appearance", server=SimpleNamespace(fixture_controls=False),
                              _request_api=lambda *a, **kw: (500, {"ok": False, "error": {"message": "Cannot read /private/box/config/ui-state/appearance.json: wrong owner"}}),
                              _json=lambda status, body: sent.append((status, body)))
    assert preview_route(handler) is True
    assert sent[0][0] == 500 and sent[0][1]["ok"] is False
    assert "/private" not in str(sent) and "--make-fixture" in str(sent)


@pytest.mark.parametrize("controls", [False, True])
def test_test_mode_banner_uses_existing_theme_components(controls):
    handler = object.__new__(dev.Handler)
    handler.path = "/"
    handler.server = SimpleNamespace(fixture_controls=controls)
    handler.wfile = io.BytesIO()
    handler.send_response = lambda status: None
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    shell = b'<body><div class="bm" id="dashboard" data-theme="fathom" data-mode="light"><main>Preview</main></div></body>'
    handler._send(200, shell, "text/html")
    body = handler.wfile.getvalue()
    if controls:
        assert b'data-mode="light"><aside id="test-mode-banner" class="bm-banner"' in body
        assert b'class="bm-banner__title"' in body and b'class="bm-banner__line"' in body
        assert b'TEST MODE' in body and b'role="status"' in body
        assert b'style=' not in body
    else:
        assert body == shell
