# SPDX-License-Identifier: Apache-2.0
"""The identity gate probe: each check's outcomes, the record, and its entry points.

No Docker and no network: the HTTP layer and the throwaway container are
replaced by FakeCaddy, an in-process model of Caddy with the gate lines,
front (or the probe's stub front) and the stub echo app, whose faults are
switched on one at a time.
"""
from __future__ import annotations

import contextlib
import copy
import json
from dataclasses import dataclass

from urllib.parse import quote

import pytest

from boxmunge.identity import gate_probe, gate_probe_sandbox as sandbox_mod
from boxmunge.identity.gate_probe_checks import (
    COOKIE_STRIP, FILE_PLACEHOLDER, FRONT_COOKIE, GATE_ANSWER, ISSUER, STUB_COOKIE, STUB_ISSUER, STUB_PASS,
    STUB_TOKEN, STUB_XFF, XFF, AuthTarget, GateTarget, cookie_pairs, cookie_steps, front_cookie_steps, live_steps, run_steps, set_cookie_name,
    stub_steps,
)
from boxmunge.identity.gate_probe_http import Request, Response
from boxmunge.identity.membership import gate_route_id
from boxmunge.identity.model import GATE_COOKIES
from boxmunge.paths import BoxPaths
from boxmunge.release_target import DeployRefused

IMAGE = "docker.io/library/caddy@sha256:" + "a" * 64
OTHER = "docker.io/library/caddy@sha256:" + "b" * 64
TWO_XFF = ("Caddy sent two X-Forwarded-For entries to the identity service; check the "
           "trusted-CDN setting (cdn_trust) and redeploy.")
NO_FILE = "This Caddy build doesn't expand {file.*} placeholders"
LEAK = "gate cookies may reach apps; revert the Caddy approval"
MANIFEST = {
    "schema_version": 5, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": "shop", "hosts": ["shop.example.com"],
    "identity": {"auth_host": "auth.example.com", "roles": ["member", "admin"]},
    "services": {"web": {"port": 3000, "smoke": "x.sh", "limits": {"memory": "1g"},
                         "routes": [{"path": "/"},
                                    {"path": "/admin*", "gate": {"roles": ["admin"]}}]}},
}


@dataclass
class FakeCaddy:
    """Caddy + gate + front/stubs. `stub`: the throwaway's stub front and echo
    (reflecting what front got); otherwise the box's front, which answers
    as the contract says. Each field is one fault."""
    token: str = "t" * 64
    stub: bool = True
    xff: str | None = None            # what front gets; None = the connecting address
    sent_token: str | None = None     # what front gets; None = the token
    strip_cookie: bool = True
    front_keeps: tuple[str, ...] = ("__Host-nbm-", "__Host-bm-gate")   # names front gets
    strip_set_cookie: bool = True
    strip_case_variants: bool = False
    front_answer: tuple[int, str] | None = None   # front's (status, body) for the gate check
    issuer: str | None = None         # None = built from Host and realm
    sent_to: str = "https://auth.example.com/r/shop"   # the box's issuer a navigation is sent to
    reachable: bool = True

    def __call__(self, reqs: list[Request]) -> list[Response]:
        return [self.answer(r) for r in reqs]

    def _reflect(self, req: Request) -> tuple[tuple[str, str], ...]:
        if not self.stub:
            return ()
        xff = "172.18.0.1" if self.xff is None else self.xff
        token = self.token if self.sent_token is None else self.sent_token
        sent = "; ".join(v for n, v in req.headers if n.lower() == "cookie").split(";")
        cookies = "; ".join(p.strip() for p in sent if p.strip().startswith(self.front_keeps))
        return ((STUB_XFF, xff), (STUB_TOKEN, token), (STUB_COOKIE, cookies))

    def answer(self, req: Request) -> Response:
        if not self.reachable:
            return Response(0, error="connection refused")
        headers = dict((n.lower(), v) for n, v in req.headers)
        if req.path.startswith("/r/"):
            realm = req.path.split("/")[2]
            issuer = self.issuer or f"https://{req.host}/r/{realm}"
            return Response(200, self._reflect(req), json.dumps({"issuer": issuer}))
        if req.path.startswith("/__boxmunge/gate/"):
            return Response(401, self._reflect(req), "")
        if self.stub and headers.get(STUB_PASS[0].lower()) == STUB_PASS[1]:
            return self._echo(req)
        if self.front_answer is not None:
            status, body = self.front_answer
            return Response(status, self._reflect(req), body)
        if headers.get("sec-fetch-mode") == "navigate":
            issuer = STUB_ISSUER if self.stub else self.sent_to
            callback = quote(f"https://{req.host}/__boxmunge/gate/callback", safe="")
            location = f"{issuer}/authorize?client_id=gate&redirect_uri={callback}&state=s"
            return Response(302, (("Location", location), *self._reflect(req)), "")
        return Response(401, self._reflect(req), '{"error":"sign_in_required"}')

    def _echo(self, req: Request) -> Response:
        lines = []
        for name, value in req.headers:
            if name.lower() != "cookie":
                continue
            kept = []
            for piece in value.split(";"):
                cname = piece.split("=", 1)[0].strip()
                if self.strip_cookie and cname in GATE_COOKIES:
                    continue
                if self.strip_case_variants and cname.lower() in {c.lower() for c in GATE_COOKIES}:
                    continue
                kept.append(piece.strip())
            lines.append("; ".join(kept))
        set_cookies = ["__Host-bm-gate=evil; Path=/; Secure; HttpOnly", "app_probe=1; Path=/",
                       "__Host-bm-gate-txn=evil; Path=/; Secure", " __Host-bm-gate =evil"]
        if self.strip_set_cookie:
            set_cookies = ["" if set_cookie_name(c) in GATE_COOKIES else c for c in set_cookies]
        return Response(200, tuple(("Set-Cookie", c) for c in set_cookies), ",".join(lines))


AUTH = AuthTarget("auth.example.com", "shop")
GATE = GateTarget("shop.example.com", "/admin", gate_route_id("web", "/admin*"), AUTH.issuer)


def stub_problems(fake: FakeCaddy):
    steps = stub_steps([GATE], [AUTH], fake.token) + cookie_steps(GATE) + front_cookie_steps(GATE, AUTH)
    return run_steps(fake, steps)


def checks_of(problems) -> set[str]:
    return {p.check for p in problems}


def text(problems) -> str:
    return "\n".join(p.message for p in problems)


# Check 1: gate answers.

def test_gate_answer_passes_on_front_302_and_401() -> None:
    assert run_steps(FakeCaddy(stub=False), live_steps([GATE], [AUTH])) == []


@pytest.mark.parametrize("answer, check, words", [
    ((200, "app"), GATE_ANSWER, "reached https://shop.example.com/admin"),
    ((503, "This page's sign-in check is misconfigured."), XFF, "trusted-CDN setting (cdn_trust)"),
    ((400, "bad request"), XFF, "X-Forwarded-For"),
    ((503, "Sign-in for this page isn't set up yet."), GATE_ANSWER, "identity reconcile"),
    ((503, "Sign-in for this page is unavailable right now. Try again in a minute."), GATE_ANSWER,
     "start the identity service"),
    ((403, ""), FILE_PLACEHOLDER, "{file.*}"),
    ((418, "teapot"), GATE_ANSWER, "got 418"),
])
def test_gate_answer_failures_name_the_check_and_fix(answer, check, words) -> None:
    problems = run_steps(FakeCaddy(stub=False, front_answer=answer), live_steps([GATE], []))
    assert problems and checks_of(problems) == {check}
    assert words in text(problems) and "Fix:" in text(problems)


def test_unreachable_caddy_is_a_named_problem() -> None:
    problems = run_steps(FakeCaddy(stub=False, reachable=False), live_steps([GATE], [AUTH]))
    assert checks_of(problems) == {GATE_ANSWER, ISSUER}
    assert "no answer from Caddy" in text(problems)


# Check 2: issuer.

def test_issuer_matches() -> None:
    assert run_steps(FakeCaddy(stub=False), live_steps([], [AUTH])) == []


def test_issuer_mismatch_fails() -> None:
    problems = run_steps(FakeCaddy(stub=False, issuer="https://evil.example/r/shop"), live_steps([], [AUTH]))
    assert checks_of(problems) == {ISSUER}
    assert "https://auth.example.com/r/shop" in text(problems)


# Check 3: cookie strip.

def test_cookie_strip_passes_when_caddy_strips_both_ways() -> None:
    assert stub_problems(FakeCaddy()) == []


def test_a_site_without_the_cookie_strip_fails_the_cookie_check() -> None:
    problems = stub_problems(FakeCaddy(strip_cookie=False))
    assert checks_of(problems) == {COOKIE_STRIP}
    assert LEAK in text(problems) and "the app received __Host-bm-gate" in text(problems)


def test_an_app_planted_gate_cookie_reaching_the_browser_fails() -> None:
    problems = stub_problems(FakeCaddy(strip_set_cookie=False))
    assert checks_of(problems) == {COOKIE_STRIP}
    assert "Set-Cookie from the app for __Host-bm-gate, __Host-bm-gate-txn" in text(problems)
    assert LEAK in text(problems)


def test_case_variants_must_pass_through() -> None:
    problems = stub_problems(FakeCaddy(strip_case_variants=True))
    assert checks_of(problems) == {COOKIE_STRIP}
    assert "vector 7" in text(problems) and "cookies that are the app's" in text(problems)


def test_set_cookie_parsing_follows_rfc6265() -> None:
    assert set_cookie_name(" __Host-bm-gate =evil; Path=/") == "__Host-bm-gate"
    assert set_cookie_name("") is None
    assert set_cookie_name("novalue; Path=/") is None
    assert set_cookie_name("=x") is None
    assert cookie_pairs("a=1; ;b=2 ,__host-bm-gate=1") == [("a", "1"), ("b", "2"), ("__host-bm-gate", "1")]


# Front gets its own cookies only.

@pytest.mark.parametrize("keeps", [("",), ("__Host-nbm-",), ("__Host-bm-gate",), ("none",)])
def test_front_must_get_exactly_its_own_cookies(keeps) -> None:
    problems = stub_problems(FakeCaddy(front_keeps=keeps))
    assert checks_of(problems) == {FRONT_COOKIE} and len(problems) == 3   # gate check, gate paths, auth host
    assert "not exactly '__Host-bm-gate=g; __Host-nbm-s-probe=s'" in text(problems)


def test_an_answer_not_from_the_stub_front_fails_the_front_cookie_check() -> None:
    problems = run_steps(FakeCaddy(stub=False), front_cookie_steps(GATE, AUTH))
    assert checks_of(problems) == {FRONT_COOKIE} and "did not reach the stub" in text(problems)


# Check 4: X-Forwarded-For.

def test_two_forwarded_for_entries_fail_with_the_cdn_fix() -> None:
    problems = stub_problems(FakeCaddy(xff="1.2.3.4, 5.6.7.8"))
    assert checks_of(problems) == {XFF}
    assert TWO_XFF in text(problems)


@pytest.mark.parametrize("xff, words", [("", "sent no X-Forwarded-For entries"),
                                        ("1.2.3.4", "passed the client's own"),
                                        ("unknown", "not an address")])
def test_other_forwarded_for_faults(xff, words) -> None:
    problems = stub_problems(FakeCaddy(xff=xff))
    assert checks_of(problems) == {XFF} and words in text(problems)


# Check 5: {file.*}.

@pytest.mark.parametrize("sent", ["", "{file./etc/caddy/idp/proxy-token}"])
def test_an_unexpanded_file_placeholder_is_named_plainly(sent) -> None:
    problems = stub_problems(FakeCaddy(sent_token=sent))
    assert checks_of(problems) == {FILE_PLACEHOLDER}
    assert NO_FILE in text(problems)
    assert "goes out empty and the identity service refuses every gated request (fails closed)" in text(problems)
    assert "revert the Caddy approval" in text(problems)


def test_a_wrong_token_is_named() -> None:
    problems = stub_problems(FakeCaddy(sent_token="x" * 64))
    assert checks_of(problems) == {FILE_PLACEHOLDER} and "not the token file's contents" in text(problems)


# Record, entry points.

@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(tmp_path)
    p.caddy.mkdir(parents=True)
    p.state.mkdir(parents=True)
    run_digest(p, IMAGE)
    return p


def run_digest(paths: BoxPaths, image: str) -> None:
    (paths.caddy / "compose.override.yml").write_text(f"services:\n  caddy:\n    image: {image}\n")


def fake_sandbox(fake: FakeCaddy, seen: list | None = None):
    @contextlib.contextmanager
    def sandbox(paths, image, token):
        if seen is not None:
            seen.append(image)
        fake.token = token
        yield fake
    return sandbox


def test_image_probe_failure_returns_problems_and_is_recorded(paths) -> None:
    seen: list = []
    problems = gate_probe.probe_caddy_image(paths, OTHER, sandbox=fake_sandbox(FakeCaddy(strip_cookie=False), seen))
    assert seen == [OTHER] and problems and all(LEAK in p for p in problems)
    last = gate_probe.last_result(paths)
    assert last["digest"] == OTHER and last["ok"] is False and last["failed_check"] == COOKIE_STRIP
    # Caddy still runs IMAGE, which no record vouches for: deploys stay stopped.
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and "not the Caddy that runs" in blocked and gate_probe.probe_command(paths) in blocked


def test_image_probe_pass_returns_nothing(paths) -> None:
    assert gate_probe.probe_caddy_image(paths, OTHER, sandbox=fake_sandbox(FakeCaddy())) == []
    assert gate_probe.last_result(paths)["ok"] is True


def test_a_throwaway_that_cannot_start_is_a_problem(paths) -> None:
    @contextlib.contextmanager
    def broken(paths, image, token):
        raise sandbox_mod.SandboxError(f"Caddy {image} did not start: bad directive")
        yield  # pragma: no cover

    problems = gate_probe.probe_caddy_image(paths, OTHER, sandbox=broken)
    assert len(problems) == 1 and "could not run Caddy" in problems[0] and "bad directive" in problems[0]


def test_seed_path_failure_blocks_identity_deploys_until_a_pass(paths) -> None:
    problems = gate_probe.run_live(paths, transport=FakeCaddy(stub=False),
                                   sandbox=fake_sandbox(FakeCaddy(sent_token="")))
    assert problems and NO_FILE in problems[0]
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and IMAGE in blocked and FILE_PLACEHOLDER in blocked
    with pytest.raises(DeployRefused) as e:
        gate_probe.probe_deploy(paths, "shop", MANIFEST, staging=False, transport=FakeCaddy(stub=False))
    assert "Identity deploys are stopped" in str(e.value)
    assert gate_probe.run_live(paths, transport=FakeCaddy(stub=False), sandbox=fake_sandbox(FakeCaddy())) == []
    assert gate_probe.deploy_blocked(paths) is None


def test_a_record_for_another_digest_blocks_even_a_pass(paths) -> None:
    assert gate_probe.run_live(paths, transport=FakeCaddy(stub=False), sandbox=fake_sandbox(FakeCaddy())) == []
    assert gate_probe.deploy_blocked(paths) is None
    run_digest(paths, OTHER)
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and OTHER in blocked and gate_probe.probe_command(paths) in blocked


def test_run_live_reports_a_live_failure(paths) -> None:
    problems = gate_probe.run_live(paths, transport=FakeCaddy(stub=False),
                                   sandbox=fake_sandbox(FakeCaddy(xff="1.2.3.4, 5.6.7.8")))
    assert problems and TWO_XFF in problems[0]
    assert gate_probe.last_result(paths)["ok"] is False


@pytest.mark.parametrize("auth", [[AUTH], []])      # with no realm left out, no gate is either
def test_run_live_probes_every_realms_routes(paths, monkeypatch, auth) -> None:
    monkeypatch.setattr(gate_probe, "fleet_targets", lambda p: ([GATE], list(auth)))
    problems = gate_probe.run_live(paths, transport=FakeCaddy(stub=False, front_answer=(503, "misconfigured")),
                                   sandbox=fake_sandbox(FakeCaddy()))
    assert problems and "https://shop.example.com/admin" in problems[0]


def test_unreadable_realms_is_a_problem_not_a_pass(paths, monkeypatch) -> None:
    def boom(p):
        raise gate_probe.StateError("realms.json is truncated")
    monkeypatch.setattr(gate_probe, "fleet_targets", boom)
    problems = gate_probe.probe_caddy_image(paths, OTHER, sandbox=fake_sandbox(FakeCaddy()))
    assert problems == [p for p in problems if "realms.json is truncated" in p] and problems


def test_probe_deploy_passes_and_refuses(paths) -> None:
    seen: list = []
    gate_probe.record(paths, IMAGE, [])

    def transport(reqs):
        seen.extend(reqs)
        return FakeCaddy(stub=False)(reqs)

    gate_probe.probe_deploy(paths, "shop", MANIFEST, staging=False, transport=transport)
    assert {(r.host, r.path) for r in seen} == {
        ("shop.example.com", "/admin"), ("auth.example.com", "/r/shop/.well-known/openid-configuration")}
    assert all(("X-Forwarded-For", "1.2.3.4, 5.6.7.8") in r.headers for r in seen)
    with pytest.raises(DeployRefused) as e:
        gate_probe.probe_deploy(paths, "shop", MANIFEST, staging=True,
                                transport=FakeCaddy(stub=False, front_answer=(503, "misconfigured")))
    assert "shop (staging)" in str(e.value) and "https://staging.shop.example.com/admin" in str(e.value)
    assert "cdn_trust" in str(e.value)


def test_probe_deploy_skips_projects_without_identity(paths) -> None:
    plain = copy.deepcopy(MANIFEST)
    del plain["identity"]
    plain["schema_version"] = 3
    plain["services"]["web"]["routes"] = [{"path": "/"}]
    gate_probe.probe_deploy(paths, "shop", plain, staging=False, transport=FakeCaddy(reachable=False))


def test_a_malformed_record_fails_noisily(paths) -> None:
    gate_probe.state_path(paths).parent.mkdir(parents=True, exist_ok=True)
    gate_probe.state_path(paths).write_text('{"ok": "yes"}')
    blocked = gate_probe.deploy_blocked(paths)
    assert blocked and "not in the shape" in blocked and gate_probe.probe_command(paths) in blocked


def test_probe_path_matches_the_route() -> None:
    assert gate_probe.probe_path("/admin*") == "/admin"
    assert gate_probe.probe_path("/a/*/b") == "/a/x/b"
    assert gate_probe.probe_path("/admin") == "/admin"


# The throwaway's own files (no Docker).

def test_throwaway_runs_with_no_network_and_no_published_port(paths, tmp_path) -> None:
    argv = sandbox_mod.run_argv(paths, IMAGE, tmp_path, "boxmunge-gate-probe-x")
    assert argv[argv.index("--network") + 1] == "none"
    assert "-p" not in argv and "--publish" not in argv and "--read-only" in argv
    assert f"{tmp_path / 'idp'}:/etc/caddy/idp:ro" in argv


def test_probe_caddyfile_and_stubs() -> None:
    cf = sandbox_mod.caddyfile(["    # cdn line"])
    assert "local_certs" in cf and f"https_port {sandbox_mod.HTTPS_PORT}" in cf and "# cdn line" in cf
    assert cf.index("/etc/caddy/ui-sites") < cf.index("/etc/caddy/sites/")
    stubs = sandbox_mod.stub_sites()
    assert "{http.request.header.X-Idp-Proxy}" in stubs and "{http.request.header.X-Forwarded-For}" in stubs
    assert f'header {STUB_COOKIE} "{{http.request.header.Cookie}}"' in stubs
    assert stubs.count("+Set-Cookie") == 4


def test_synthetic_sites_use_the_gate_generator() -> None:
    caddy_gate = pytest.importorskip("boxmunge.identity.caddy_gate")
    sites = sandbox_mod.synthetic_sites()
    assert sites.count(caddy_gate.FRONT_COOKIE_DROP) == 3   # gate paths, gate check, auth host
    assert caddy_gate.COOKIE_STRIP in sites and caddy_gate.SET_COOKIE_STRIP in sites
    assert f"route={sandbox_mod.PROBE_TARGET.route_id}" in sites


@pytest.mark.integration
def test_real_caddy_throwaway_probe(paths) -> None:  # pragma: no cover - needs Docker and root
    pytest.skip("run by hand on a box: probe_caddy_image(paths, <approved caddy digest>) must return []")
