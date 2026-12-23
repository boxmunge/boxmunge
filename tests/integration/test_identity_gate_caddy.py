"""The identity gate as a real Caddy runs it: boxmunge's generated gated
sites (production and staging.) and auth-host site, a stub front and a stub
echo app (tests/integration/identity_stub_front.py), and a client in
Caddy's network namespace sending raw HTTPS requests. Run twice: without a
trusted CDN and with one (cdn_trust's lines, trusting the client's address).

Docker-backed: one module at a time.
"""
from __future__ import annotations

import base64
import json
import secrets
import subprocess
import uuid
from pathlib import Path

import pytest

from boxmunge import caddy as caddy_gen
from boxmunge.cdn_trust import CdnTrust, trust_region
from boxmunge.identity import auth_sites, caddy_gate
from tests.identity import caddy_gate_cases as c
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

CADDY = "caddy:2-alpine"
PY = "python:3.13-slim-trixie"
STUB = Path(__file__).with_name("identity_stub_front.py")
GATE, TXN = "__Host-bm-gate", "__Host-bm-gate-txn"
PROD, STAGING, AUTH = "shop.example.com", "staging.shop.example.com", "auth.example.com"
CDN_CLIENT = "203.0.113.9"
BLOG, PLAIN = "blog.example.com", "plain.example.com"
# Sites with no catch-all route, one with identity and one without: what
# Caddy does with a path no route matches, and with errors, must not differ.
BLOG_M = {"schema_version": 5, "project": "blog", "hosts": [BLOG],
          "services": {"web": {"port": 8000, "routes": [{"path": "/api*"},
                                                        {"path": "/admin*", "gate": True}]}},
          "identity": {"auth_host": AUTH}}
PLAIN_M = {"schema_version": 3, "project": "plain", "hosts": [PLAIN],
           "services": {"web": {"port": 8000, "routes": [{"path": "/api*"}]}}}
ROUTES = [(PROD, "/admin/x"), (STAGING, "/admin/x"), (PROD, "/ws/x")]
LABEL = "boxmunge.test=identity-gate-caddy"   # every container and network this module makes

_CLIENT = r'''
import json, socket, ssl, sys
out = []
for req in json.loads(sys.argv[1]):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 443), timeout=20),
                           server_hostname=req["host"])
    head = f"{req.get('method', 'GET')} {req['path']} HTTP/1.1\r\nHost: {req['host']}\r\n"
    head += "".join(f"{k}: {v}\r\n" for k, v in req.get("headers", []))
    sock.sendall((head + "Connection: close\r\n\r\n" + req.get("body", "")).encode("latin-1"))
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except (socket.timeout, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
        if req.get("upgrade") and b"\r\n\r\n" in data:
            break
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    out.append({"status": int(lines[0].split()[1]),
                "headers": [l.split(":", 1) for l in lines[1:] if ":" in l],
                "body": body.decode("latin-1")})
print(json.dumps(out))
'''


def _run(args, check=True):
    r = subprocess.run(args, capture_output=True, text=True, timeout=300, check=False)
    if check and r.returncode:
        raise AssertionError(f"{args[:4]} exited {r.returncode}:\n{r.stdout}\n{r.stderr}")
    return r


@pytest.fixture(params=["direct", "cdn"], scope="module")
def stack(request, tmp_path_factory):
    tag = uuid.uuid4().hex[:8]
    tmp = tmp_path_factory.mktemp(f"idgate-{request.param}")
    net, front, app, cad = (f"bmtest-idgate-{x}-{tag}" for x in ("net", "front", "app", "caddy"))
    token = secrets.token_hex(32)
    (tmp / "idp").mkdir()
    (tmp / "idp" / "proxy-token").write_text(token + "\n")
    m = c.manifest()
    sites = (caddy_gen.generate_caddy_config(m) + caddy_gen.generate_staging_caddy_config(m)
             + caddy_gen.generate_caddy_config(BLOG_M) + caddy_gen.generate_caddy_config(PLAIN_M)
             + auth_sites.generate([AUTH]))
    assert token not in sites
    # The test network stands in for boxmunge-idp-ingress and boxmunge-proxy.
    unmodified = sites
    sites = sites.replace(caddy_gate.FRONT_UPSTREAM, f"{front}:7441")
    trust = trust_region(CdnTrust(("127.0.0.1/32",), "X-Client-IP")) if request.param == "cdn" else []
    caddyfile, generated = tmp / "Caddyfile", tmp / "generated.caddyfile"
    head = ["{", "    admin off", "    local_certs", *trust, "}"]
    caddyfile.write_text("\n".join([*head, sites]))
    # As generated (front's real network name): what `caddy adapt` checks.
    generated.write_text("\n".join([*head, unmodified]))
    for f in (caddyfile, generated, tmp / "idp" / "proxy-token"):
        f.chmod(0o644)
    label = ["--label", f"{LABEL}-{tag}"]
    try:
        _run(["docker", "network", "create", *label, "--internal", net])
        _run(["docker", "run", "-d", *label, "--name", front, "--network", net,
              "-v", f"{STUB}:/stub.py:ro", "-v", f"{tmp / 'idp'}:/idp:ro",
              PY, "python3", "-I", "/stub.py", "front", "/idp/proxy-token"])
        _run(["docker", "run", "-d", *label, "--name", app, "--network", net,
              *[a for alias in ("shop-web", "shop-live", "shop-staging-web", "shop-staging-live",
                                "blog-web", "plain-web")
                for a in ("--network-alias", alias)],
              "-v", f"{STUB}:/stub.py:ro", PY, "python3", "-I", "/stub.py", "app"])
        _run(["docker", "run", "-d", *label, "--name", cad, "--network", net,
              "-v", f"{caddyfile}:/etc/caddy/Caddyfile:ro",
              "-v", f"{generated}:/etc/caddy/generated.caddyfile:ro", "-v", f"{tmp / 'idp'}:/etc/caddy/idp:ro",
              CADDY])
        _run(["docker", "exec", cad, "sh", "-c", "for i in $(seq 50); do nc -z 127.0.0.1 443 "
              "&& exit 0; sleep 0.2; done; exit 1"])
        yield {"mode": request.param, "caddy": cad, "front": front, "app": app, "token": token,
               "sites": sites, "label": label}
    finally:
        for name in (cad, app, front):
            _run(["docker", "rm", "-f", name], check=False)
        _run(["docker", "network", "rm", net], check=False)
        left = _run(["docker", "ps", "-aq", "--filter", f"label={LABEL}-{tag}"], check=False).stdout
        assert not left.strip(), f"containers left behind: {left}"


def _send(stack, reqs):
    return json.loads(_run(["docker", "run", "--rm", *stack["label"], "--network",
                            f"container:{stack['caddy']}", PY,
                            "python3", "-I", "-c", _CLIENT, json.dumps(reqs)]).stdout)


def _seen(stack):
    out = _run(["docker", "exec", stack["front"], "sh", "-c", "cat /tmp/seen.jsonl; : > /tmp/seen.jsonl"]).stdout
    return [json.loads(line) for line in out.splitlines() if line]


def _echo(resp):
    """What the app received: the body, or a WebSocket 101's X-Echo."""
    if resp["status"] == 101:
        value = [v for k, v in resp["headers"] if k.lower() == "x-echo"][0].strip()
        return json.loads(base64.b64decode(value))
    assert resp["status"] == 200, resp
    return json.loads(resp["body"])


def _header_values(echo, name):
    return [v for k, v in echo["headers"] if k.lower() == name.lower()]


def _req(host, path, headers=(), **kw):
    ws = path.startswith("/ws")
    extra = [("Upgrade", "websocket"), ("Connection", "Upgrade"), ("Sec-WebSocket-Version", "13"),
             ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")] if ws else []
    return {"host": host, "path": path, "headers": [*extra, *headers], "upgrade": ws, **kw}


# --- contract §7.1 cookie vectors ---------------------------------------------

@pytest.mark.parametrize("host,path", ROUTES)
def test_cookie_vectors(stack, host, path):
    # Each vector as separate Cookie lines (HTTP/1.1), then joined into one (the HTTP/2 shape).
    vectors = [v for v in c.REQUEST_VECTORS for _ in (0, 1)]
    forms = [[("Cookie", line) for line in v["cookie_lines"]] if i % 2 == 0
             else [("Cookie", "; ".join(v["cookie_lines"]))] for i, v in enumerate(vectors)]
    resps = _send(stack, [_req(host, path, form) for form in forms])
    for vector, resp in zip(vectors, resps):
        got = _header_values(_echo(resp), "Cookie")
        assert c.app_pairs(got) == vector["app_pairs"], (vector["id"], got)
        if "never_parsable" in vector:
            assert all(n != vector["never_parsable"] for n, _ in c.request_cookies(got)), (vector["id"], got)


@pytest.mark.parametrize("host,path", [*ROUTES, (PROD, "/__boxmunge/gate/x"), (AUTH, "/r/shop/x")])
def test_front_gets_only_its_cookies_and_the_app_keeps_its_own(stack, host, path):
    _seen(stack)
    cases = c.FRONT_COOKIE_CASES
    resps = _send(stack, [_req(host, path, [("Cookie", line) for line in sent]) for sent, _ in cases.values()])
    seen = _seen(stack)
    assert len(seen) == len(cases)
    for (case, (sent, want)), record, resp in zip(cases.items(), seen, resps):
        # HTTP drops the blanks at the end of a header value.
        assert _header_values(record, "Cookie") == [v.rstrip() for v in want], case
        if (host, path) in ROUTES:
            app = [p for p in c.app_pairs(sent) if p.partition("=")[0].strip() not in (GATE, TXN)]
            got = c.app_pairs(_header_values(_echo(resp), "Cookie"))
            if case != "app value holding an allowed name":   # the app-side strip counts blanks too
                assert got == app, case


@pytest.mark.parametrize("host,path", ROUTES)
@pytest.mark.parametrize("which,kept", [(str(v["id"]), v["browser_receives"]) for v in c.RESPONSE_VECTORS]
                         + [("nameless", ["keep=1"])])
def test_set_cookie_vectors(stack, host, path, which, kept):
    (resp,) = _send(stack, [_req(host, f"{path}?set={which}")])
    assert resp["status"] in (200, 101), resp            # the app answered
    lines = c.browser_receives([v.strip() for k, v in resp["headers"] if k.lower() == "set-cookie"])
    assert lines == kept


# --- stripped headers, the token, XFF ----------------------------------------------

STRIPPED = [("X-Original-URL", "/evil"), ("X-Rewrite-URL", "/evil"), ("X-Forwarded-Uri", "/evil"),
            ("X-Forwarded-Method", "DELETE"), ("X-Forwarded-Host", "evil.example"),
            ("X-Boxmunge-Session-Proof", "forged"), ("X-Idp-Proxy", "forged")]


@pytest.mark.parametrize("host,path", ROUTES)
def test_client_copies_never_reach_front_or_app(stack, host, path):
    _seen(stack)
    (resp,) = _send(stack, [_req(host, path, STRIPPED)])
    echo = _echo(resp)
    app = {k.lower() for k, _ in echo["headers"]}
    for name in ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Uri", "X-Forwarded-Method",
                 "X-Boxmunge-Session-Proof"):
        assert name.lower() not in app, name
    assert _header_values(echo, "X-Forwarded-Host") in ([], [host])   # Caddy's own, never the client's
    (check,) = [r for r in _seen(stack) if r["path"].startswith("/gate/check")]
    h = {k.lower(): v for k, v in check["headers"]}
    assert h["x-forwarded-uri"] == path and h["x-forwarded-method"] == "GET"
    assert h["x-forwarded-host"] == host and h["x-idp-proxy"] == stack["token"]
    assert "x-original-url" not in h and "x-rewrite-url" not in h and "x-boxmunge-session-proof" not in h


def test_one_xff_address_everywhere(stack):
    _seen(stack)
    spoof = [("X-Forwarded-For", "1.2.3.4, 5.6.7.8"), ("X-Client-IP", CDN_CLIENT)]
    _send(stack, [_req(PROD, "/admin/x", spoof), _req(PROD, "/__boxmunge/gate/signout", spoof),
                  _req(AUTH, "/r/shop/.well-known/openid-configuration", spoof)])
    seen = _seen(stack)
    assert len(seen) == 3
    want = CDN_CLIENT if stack["mode"] == "cdn" else "127.0.0.1"
    for record in seen:
        assert [v for k, v in record["headers"] if k.lower() == "x-forwarded-for"] == [want], record
        assert [v for k, v in record["headers"] if k.lower() == "x-forwarded-proto"] == ["https"]


def test_token_only_from_the_mount(stack):
    assert stack["token"] not in stack["sites"]


# --- fail closed --------------------------------------------------------------------

PATH_VARIANTS = ["/ADMIN", "/Admin/x", "//admin/x", "///admin/x", "/%2e/admin/x", "/./admin/x",
                 "/x/../admin/x", "/%61dmin/x", "/%41DMIN/x", "/admin%2Fx", "/admin%2fx", "/admin/",
                 "/admin;x", "/admin%00", "/ws/x", "/WS"]


@pytest.mark.parametrize("host", [PROD, STAGING])
@pytest.mark.parametrize("path", PATH_VARIANTS)
def test_path_variants_stay_gated(stack, host, path):
    (resp,) = _send(stack, [_req(host, path, [("X-Test-Deny", "1")])])
    assert resp["status"] in (400, 401), (path, resp)    # never the app's 200
    if resp["status"] == 401:
        assert "sign_in_required" in resp["body"]


@pytest.mark.parametrize("path", ["/__BoxMunge/gate/signout", "/__BOXMUNGE/gate/x", "/__boxmunge/GATE/x",
                                  "//__boxmunge/gate/x", "/%5F%5Fboxmunge/gate/x"])
def test_reserved_prefix_case_variants_go_to_front(stack, path):
    _seen(stack)
    (resp,) = _send(stack, [_req(PROD, path, [("X-Test-Deny", "1")])])
    seen = _seen(stack)
    assert resp["status"] == 200 and len(seen) == 1, (path, resp, seen)
    assert json.loads(resp["body"])["path"] == seen[0]["path"]   # front's echo, not the app's


def test_caddy_adapts_the_generated_config(stack):
    r = _run(["docker", "exec", stack["caddy"], "caddy", "adapt", "--config",
              "/etc/caddy/generated.caddyfile", "--adapter", "caddyfile", "--validate"], check=False)
    assert r.returncode == 0, r.stderr
    adapted = json.loads(r.stdout)
    text = json.dumps(adapted)
    assert "/gate/check?route=g-50593ac22e94aef485e2" in text
    assert caddy_gate.FRONT_UPSTREAM in text and "{file./etc/caddy/idp/proxy-token}" in text
    assert stack["token"] not in text


def test_auth_host_serves_only_r(stack):
    ok, other, root = _send(stack, [_req(AUTH, "/r/shop/x"), _req(AUTH, "/admin"), _req(AUTH, "/")])
    assert ok["status"] == 200 and json.loads(ok["body"])["path"] == "/r/shop/x"
    assert other["status"] == root["status"] == 404


def test_idp_down_is_503_never_the_app(stack):
    _run(["docker", "stop", "-t", "1", stack["front"]])
    try:
        for host, path in ROUTES:
            (resp,) = _send(stack, [_req(host, path)])
            assert resp["status"] == 503 and caddy_gate.DOWN_MESSAGE in resp["body"]
        (public,) = _send(stack, [_req(PROD, "/")])
        assert public["status"] == 200                      # ungated routes unaffected
    finally:
        _run(["docker", "start", stack["front"]])


# --- errors and unmatched paths behave as on a site without identity ---------------

def test_unmatched_path_as_without_identity(stack):
    blog, plain = _send(stack, [_req(BLOG, "/nothing"), _req(PLAIN, "/nothing")])
    assert (blog["status"], blog["body"]) == (plain["status"], plain["body"]), (blog, plain)


def test_oversized_gate_request_is_413(stack):
    big = "x" * (17 * 1024)
    (resp,) = _send(stack, [_req(PROD, "/__boxmunge/gate/callback", [("Content-Length", str(len(big)))],
                                 method="POST", body=big)])
    assert resp["status"] == 413, resp


def test_app_down_is_502_gated_or_not(stack):
    _run(["docker", "stop", "-t", "1", stack["app"]])
    try:
        resps = _send(stack, [_req(PROD, "/"), _req(PROD, "/admin/x"), _req(STAGING, "/admin/x"),
                              _req(BLOG, "/api/x"), _req(BLOG, "/admin/x"), _req(PLAIN, "/api/x")])
        assert [r["status"] for r in resps] == [502] * 6, resps
        assert all(caddy_gate.DOWN_MESSAGE not in r["body"] for r in resps)
    finally:
        _run(["docker", "start", stack["app"]])
