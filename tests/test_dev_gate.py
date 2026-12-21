# SPDX-License-Identifier: Apache-2.0
"""Test operator paths require explicit local mode and never reach live gates."""
import json

import pytest

from gate import dev

ID = "01J" + "A" * 23


@pytest.fixture
def gate(monkeypatch):
    calls = []
    def api(path, method, target, **kwargs):
        calls.append((method, target, kwargs))
        if target == "/v1/ui":
            return {"ok": True, "data": {"fixture": True, "mode": "dev-controls"}}
        return {"ok": True, "data": {"approval_id": ID, "plan": "Reset fixture shop"}}
    monkeypatch.setattr(dev, "request_api", api)
    gate = dev.DevGate("fixture.sock", "http://127.0.0.1:47479")
    gate.host, gate.origin = "127.0.0.1:47480", "http://127.0.0.1:47480"
    return gate, calls


@pytest.mark.parametrize("bind", ["0.0.0.0", "10.0.0.1", "::", "example.com", "localhost"])
def test_non_loopback_and_named_binds_are_refused_before_api_access(monkeypatch, bind):
    monkeypatch.setattr(dev, "DevGate", lambda *a: pytest.fail("invalid bind reached fixture API"))
    with pytest.raises(SystemExit) as error:
        dev.main(["--dev", "--bind", bind, "--socket", "unused.sock"])
    assert error.value.code == 1


def test_dev_flag_is_required_before_any_socket_is_opened(monkeypatch):
    monkeypatch.setattr(dev, "DevGate", lambda *a: pytest.fail("missing --dev reached API"))
    with pytest.raises(SystemExit) as error:
        dev.main(["--socket", "unused.sock"])
    assert error.value.code == 2


@pytest.mark.parametrize("data", [{"mode": "installed"}, {"mode": "dev", "fixture": True},
    {"mode": "dev-controls", "fixture": False}])
def test_production_and_plain_observe_apis_are_refused(monkeypatch, data):
    monkeypatch.setattr(dev, "request_api", lambda *a: {"ok": True, "data": data})
    with pytest.raises(ValueError, match="production API is refused"):
        dev.DevGate("api.sock", "http://127.0.0.1:47479")


@pytest.mark.parametrize("path,status", [("/", 200), ("/login", 200), ("/approve/" + ID, 200), ("/missing", 404)])
def test_every_dev_page_has_a_permanent_test_banner(gate, path, status):
    instance, _ = gate
    code, headers, body = instance.handle("GET", path, {"Host": instance.host}, b"")
    assert code == status and "text/html" in headers["Content-Type"]
    assert b'role="status">TEST MODE' in body and b"Approve (test)" in body


def test_test_operator_and_approval_use_only_fixed_fixture_routes(gate):
    instance, calls = gate
    host = {"Host": instance.host}
    _, headers, raw = instance.handle("GET", "/api/context", host, b"")
    context = json.loads(raw)
    assert context["operator"] == "Test operator" and context["signed_in"] is True
    assert "HttpOnly" in headers["Set-Cookie"]
    instance.handle("GET", "/api/approval?id=" + ID, host, b"")
    body = json.dumps({"approval_id": ID}).encode()
    before = len(calls)
    with pytest.raises(ValueError):
        instance.handle("POST", "/api/approve", host, body)
    assert len(calls) == before
    origin = {**host, "Origin": instance.origin, "Sec-Fetch-Site": "same-origin",
              "X-CSRF-Token": context["csrf"], "Cookie": headers["Set-Cookie"].split(";", 1)[0]}
    assert json.loads(instance.handle("POST", "/api/approve", origin, body)[2])["approved"] is True
    assert calls[-1] == ("POST", "/v1/dev/approval", {"document": {"approval_id": ID}})
    assert instance.handle("GET", "/", {"Host": "evil.example"}, b"")[0] == 403


@pytest.mark.parametrize("value", ["https://127.0.0.1:47480", "http://localhost:47480", "http://0.0.0.0:47480",
    "http://user@127.0.0.1:47480", "http://127.0.0.1:47480/", "http://127.0.0.1:47480?x=1"])
def test_origins_cannot_escape_literal_loopback(value):
    with pytest.raises(ValueError):
        dev.origin(value)


def test_test_gate_returns_only_to_the_configured_dashboard(gate, monkeypatch):
    from gate import dev
    instance, _ = gate
    def api(socket, method, target, **kwargs):
        return {"ok": True, "data": {"return_to": "/panels?project=shop"}}
    monkeypatch.setattr(dev, "request_api", api)
    monkeypatch.setattr(instance, "_csrf", lambda headers: None)
    instance.host, instance.origin = "127.0.0.1:47480", "http://127.0.0.1:47480"
    status, _, raw = instance.handle("POST", "/api/approve", {"Host": instance.host},
                                     json.dumps({"approval_id": ID}).encode())
    assert status == 200
    assert json.loads(raw)["return_to"] == instance.dashboard + "/panels?project=shop"
    assert json.loads(raw)["dashboard"] == instance.dashboard + "/"
