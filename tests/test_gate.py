# SPDX-License-Identifier: Apache-2.0

import pytest
import hashlib
from urllib.parse import parse_qs, urlsplit

from gate.app import Gate
from tests.gate_headers import MessageGate
from gate.security import CSRF_COOKIE, CSP, LOGIN_COOKIE, Limits, cookie, proof
from boxmunge.api.sessions import Sessions
from boxmunge.ui_caddy import generate

KEY = b"g" * 32
TOKEN = "a" * 64


@pytest.fixture
def gate():
    calls = []
    def apid(operation, params):
        calls.append((operation, params))
        if operation == "appearance.get":
            return {"theme": "graphite", "mode": "dark"}
        if operation == "session.check":
            if params["session"] != "sssssssssssssssssssssssssssssssssssssssssss":
                raise ValueError("Session expired")
            return {"plugin": "dashboard"}
        if operation == "session.exchange":
            return {"session": "sssssssssssssssssssssssssssssssssssssssssss"}
        return {"id": "challenge"}
    app = MessageGate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}}, apid, KEY, TOKEN)
    app.calls = calls
    return app


def headers(host="auth.example.com", *, csrf=False):
    result = {"Host": host, "X-Gate-Proxy": TOKEN, "X-Real-IP": "192.0.2.1"}
    if csrf:
        result.update({"Cookie": CSRF_COOKIE + "=" + "c" * 32, "X-CSRF-Token": "c" * 32,
                       "Origin": "https://" + host})
    return result


def test_proxy_token_and_host_are_required(gate):
    assert gate.handle("GET", "/login", {"Host": "auth.example.com"}, b"")[0] == 403
    assert gate.handle("GET", "/login", headers("evil.example.com"), b"")[0] == 403
    assert not gate.calls


def test_forward_auth_redirects_without_session_and_attaches_proof(gate):
    navigation = {**headers("ui.example.com"), "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
    status, result, _ = gate.handle("GET", "/forward-auth", navigation, b"")
    assert status == 303
    assert result["Location"].startswith("https://auth.example.com/login?host=ui.example.com&nonce_hash=")
    nonce = result["Set-Cookie"].split(";", 1)[0].split("=", 1)[1]
    assert parse_qs(urlsplit(result["Location"]).query)["nonce_hash"] == [hashlib.sha256(nonce.encode()).hexdigest()]
    assert "HttpOnly" in result["Set-Cookie"] and result["Set-Cookie"].startswith(LOGIN_COOKIE + "=")
    assert "Max-Age=300" in result["Set-Cookie"]
    h = {**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=sssssssssssssssssssssssssssssssssssssssssss"}
    status, result, _ = gate.handle("GET", "/forward-auth", h, b"")
    assert status == 200 and result["X-Boxmunge-Session-Proof"].count(".") == 1
    assert "sssssssssssssssssssssssssssssssssssssssssss" not in result["X-Boxmunge-Session-Proof"]


def test_gate_proof_matches_apid_verifier(paths):
    store = Sessions(paths, KEY, credential_active=lambda _: True, clock=lambda: 1000)
    session = store.exchange(store.issue_code("key", "ui.example.com", "0" * 64), "ui.example.com", "0" * 64)
    assert store.consume(proof(KEY, session, "dashboard", now=1000), "dashboard")


def test_csrf_and_origin_checked_before_apid(gate):
    for h in (headers(), {**headers(csrf=True), "Origin": "https://evil.example.com"}):
        with pytest.raises(ValueError, match="security check"):
            gate.handle("POST", "/api/login.start", h, b'{"host":"ui.example.com"}')
    assert not gate.calls
    assert gate.handle("POST", "/api/login.start", headers(csrf=True), b'{"host":"ui.example.com"}')[0] == 200


def test_gate_serves_only_own_static_content_and_strict_cookie(gate):
    status, result, body = gate.handle("GET", "/enroll/123", headers(), b"")
    assert status == 200 and b"gate.js" in body and "HttpOnly" in result["Set-Cookie"]
    assert "'unsafe-inline'" not in CSP and "frame-ancestors 'none'" in CSP
    assert gate.handle("GET", "/../../config/ui-admission.key", headers(), b"")[0] == 404
    assert gate.handle("GET", "/api/context", headers("ui.example.com"), b"")[0] == 404
    value = cookie("__Host-boxmunge-session", "x")
    assert "Domain=" not in value and "Secure" in value and "SameSite=Strict" in value


def test_exchange_uses_a_new_same_origin_page_before_dashboard(gate):
    status, result, body = gate.handle("GET", "/__boxmunge/session?code=abc", {**headers("ui.example.com"), "Cookie": LOGIN_COOKIE + "=" + "n" * 43}, b"")
    assert status == 200 and "__Host-boxmunge-session=" in result["Set-Cookie"][0]
    assert b"/__boxmunge/session.js" in body
    assert gate.calls == [("session.exchange", {"host": "ui.example.com", "code": "abc", "nonce_hash": hashlib.sha256(("n" * 43).encode()).hexdigest()})]


def test_limits_are_per_address_and_purpose_with_ipv6_subnets():
    now = [1000]
    limits = Limits(clock=lambda: now[0])
    for _ in range(12):
        limits.attempt("2001:db8::1")
    with pytest.raises(ValueError, match="Too many"):
        limits.attempt("2001:db8::2")
    limits.attempt("2001:db8:1::1")
    limits.attempt("2001:db8::1", "approval")
    for i in range(300):
        limits.attempt(f"192.0.2.{i % 250}", "exchange")
    limits.attempt("198.51.100.1")
    now[0] += 300
    limits.attempt("2001:db8::1")


def test_caddy_strips_incoming_proof_cookies_and_login_queries():
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN, {})
    assert "forward_auth boxmunge-gate.boxmunge-gate-ingress:8001" in config
    assert "request_header -X-Boxmunge-Session-Proof" in config
    assert "header_up -Cookie" in config
    assert 'request>uri regexp "^([^?]{0,1000}).*$" "${1}"' in config
    assert "@gate path /login" in config
    assert TOKEN in config


def test_auth_root_guidance_starts_login_at_the_dashboard(gate):
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN, {})
    assert 'respond "Open your dashboard to sign in." 404' in config
    assert 'Open /login' not in config
    status, response, body = gate.handle("GET", "/", headers(), b"")
    assert status == 404
    assert b"Open your dashboard to sign in." in body
    assert b"/login" not in body
    assert "Location" not in response and "Set-Cookie" not in response
    assert not gate.calls


def test_image_has_no_dependencies_and_compose_is_confined():
    from pathlib import Path
    import yaml
    dockerfile = Path("gate/Dockerfile").read_text()
    assert "pip install" not in dockerfile and "@sha256:" in dockerfile
    svc = yaml.safe_load(Path("gate/compose.yml").read_text())["services"]["gate"]
    assert svc["read_only"] and svc["cap_drop"] == ["ALL"]
    assert "ports" not in svc and "privileged" not in svc
    assert all("docker.sock" not in mount and "passkeys" not in mount for mount in svc["volumes"])


def test_missing_or_short_cookies_do_not_reach_apid(gate):
    for value in ("", "short", "x" * 44):
        h = {**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=" + value,
             "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
        assert gate.handle("GET", "/forward-auth", h, b"")[0] == 303
    assert not gate.calls


def test_exchange_is_limited_per_address(gate):
    for _ in range(12):
        gate.handle("GET", "/__boxmunge/session?code=abc", {**headers("ui.example.com"), "Cookie": LOGIN_COOKIE + "=" + "n" * 43}, b"")
    with pytest.raises(ValueError, match="Too many"):
        gate.handle("GET", "/__boxmunge/session?code=abc", {**headers("ui.example.com"), "Cookie": LOGIN_COOKIE + "=" + "n" * 43}, b"")
    h = {**headers("ui.example.com"), "X-Real-IP": "198.51.100.1", "Cookie": LOGIN_COOKIE + "=" + "n" * 43}
    assert gate.handle("GET", "/__boxmunge/session?code=abc", h, b"")[0] == 200


def test_unknown_operation_does_not_spend_login_budget(gate):
    for _ in range(30):
        assert gate.handle("POST", "/api/unknown", headers(csrf=True), b"{}")[0] == 404
    assert gate.handle("POST", "/api/login.start", headers(csrf=True), b'{"host":"ui.example.com"}')[0] == 200


def test_missing_login_cookie_never_exchanges_a_code(gate):
    status, response, body = gate.handle("GET", "/__boxmunge/session?code=abc", headers("ui.example.com"), b"")
    assert status == 400 and response["Content-Type"] == "text/html; charset=utf-8"
    assert b'<a href="/">Sign in again</a>' in body
    assert b"browser" in body and "Set-Cookie" not in response
    assert not gate.calls


def test_plugin_response_headers_and_service_workers_are_confined():
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN, {})
    assert "header Service-Worker script" in config
    assert 'respond @service_worker "Service workers are unavailable on this dashboard." 403' in config
    assert "header_down -Set-Cookie" in config and "header_down -Service-Worker-Allowed" in config


@pytest.mark.parametrize("mode,destination", [
    (None, None), ("cors", "empty"), ("same-origin", "empty"),
    ("navigate", "iframe"), ("navigate", None), (None, "document"),
])
@pytest.mark.parametrize("session", [None, "e" * 43])
def test_only_top_level_navigation_can_replace_login_nonce(gate, mode, destination, session):
    request = {**headers("ui.example.com"), "Cookie": LOGIN_COOKIE + "=" + "n" * 43}
    if mode is not None:
        request["Sec-Fetch-Mode"] = mode
    if destination is not None:
        request["Sec-Fetch-Dest"] = destination
    if session is not None:
        request["Cookie"] += "; __Host-boxmunge-session=" + session
    status, response, _ = gate.handle("GET", "/forward-auth", request, b"")
    assert status == 401
    assert "Set-Cookie" not in response and "Location" not in response
    assert gate.calls == ([] if session is None else [
        ("session.check", {"host": "ui.example.com", "session": session})])


@pytest.mark.parametrize("ip,key", [
    ("192.0.2.1", "192.0.2.1"), ("2001:db8::1234", "2001:db8::/64"),
    ("::ffff:192.0.2.1", "192.0.2.1"),
])
def test_login_start_address_comes_from_the_proxy_not_the_body(gate, ip, key):
    request = {**headers(csrf=True), "X-Real-IP": ip}
    gate.handle("POST", "/api/login.start", request,
                b'{"host":"ui.example.com","nonce_hash":"binding","address":"forged"}')
    assert gate.calls == [("login.start", {"host": "ui.example.com", "nonce_hash": "binding", "address": key})]


def test_top_level_navigation_with_expired_session_starts_a_fresh_login(gate):
    request = {**headers("ui.example.com"), "Sec-Fetch-Mode": "navigate",
               "Sec-Fetch-Dest": "document", "Cookie": "__Host-boxmunge-session=" + "e" * 43}
    status, response, _ = gate.handle("GET", "/forward-auth", request, b"")
    assert status == 303 and "nonce_hash=" in response["Location"]
    assert response["Set-Cookie"].startswith(LOGIN_COOKIE + "=")


@pytest.mark.parametrize("extra,status", [
    ({"Accept": "text/html"}, 303),
    ({"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, 303),
    ({"Accept": "application/json"}, 401),
    ({"Accept": "*/*"}, 401),
    ({"Accept": "text/html;q=0"}, 401),
    ({"Accept": "text/html;q=invalid"}, 401),
    ({"Accept": "text/html", "Sec-Fetch-Site": "same-origin"}, 401),
    ({"Accept": "text/html", "Sec-Fetch-Mode": "cors"}, 401),
    ({"Accept": "text/html", "Sec-Purpose": "prefetch"}, 401),
    ({"Accept": "text/html", "Sec-Purpose": "prerender"}, 401),
    ({"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Purpose": "prefetch"}, 401),
    ({"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Purpose": ""}, 401),
])
@pytest.mark.parametrize("session", [None, "e" * 43])
def test_legacy_html_navigation_and_speculative_requests(gate, extra, status, session):
    request = {**headers("ui.example.com"), **extra}
    if session is not None:
        request["Cookie"] = "__Host-boxmunge-session=" + session
    actual, response, _ = gate.handle("GET", "/forward-auth", request, b"")
    assert actual == status
    assert ("Set-Cookie" in response) == (status == 303)
    assert ("Location" in response) == (status == 303)


def test_custom_plugin_host_streams_without_gate_response_headers():
    config = generate("auth.example.com", {"custom-ui.example.net": "dashboard"}, TOKEN, {})
    assert "custom-ui.example.net {" in config
    plugin = config.split("reverse_proxy boxmunge-plugin-dashboard.", 1)[1]
    assert "flush_interval -1" in plugin and "stream_timeout 0" in plugin and "read_timeout 0" in plugin
    assert "header_down -Set-Cookie" in plugin and "header_down -Service-Worker-Allowed" in plugin
    assert "Content-Security-Policy" not in plugin and "Cross-Origin-Opener-Policy" not in plugin
    assert "copy_headers X-Boxmunge-Session-Proof" in config
