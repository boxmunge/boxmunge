# SPDX-License-Identifier: Apache-2.0
"""The gate probe's checks: which requests to send, and how to judge each answer.

Pure: every check is a list of (request, judge) steps, run by
`run_steps` over any transport (the box's Caddy on 127.0.0.1:443, or the
throwaway Caddy). A judge returns the problems one answer shows, each
naming its check and the fix.

Checks (names as recorded):
- gate-answer: a gated route asked with no cookie gets front's answers
  exactly (contract §5.1 row 6, §5.2): a navigation gets 302 to
  `<issuer>/authorize` with `redirect_uri=https://<host>/__boxmunge/gate/callback`,
  anything else 401 with JSON `error` `sign_in_required`; never a 503 or 400;
- issuer: the auth host's discovery document names the realm's issuer;
- cookie-strip: the contract's cookie vectors 2, 4, 5, 7, 8 and 9 sent to a
  stub echo app through the gate: no gate cookie reaches it, the case
  variants and the app's own cookies do, and no parsable gate cookie the
  app sets reaches the browser, while the app's own does (stub only);
- front-cookie: front gets the cookies it reads and not the app's own, on
  the gate check, the gate's own paths and the auth host (stub only);
- x-forwarded-for: front gets exactly one X-Forwarded-For entry when the
  client sent two (stub only; live, front's own refusal shows it);
- file-placeholder: the X-Idp-Proxy header front gets is the token file's
  contents (stub only; live, front's 403 shows it).
"""
from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from urllib.parse import parse_qs, urlsplit

from boxmunge.identity.gate_probe_http import Request, Response
from boxmunge.identity.model import GATE_COOKIES

GATE_ANSWER, ISSUER, COOKIE_STRIP = "gate-answer", "issuer", "cookie-strip"
FRONT_COOKIE = "front-cookie"
XFF, FILE_PLACEHOLDER = "x-forwarded-for", "file-placeholder"
CHECKS = (GATE_ANSWER, ISSUER, COOKIE_STRIP, FRONT_COOKIE, XFF, FILE_PLACEHOLDER)

# What the probe sends as the client's own X-Forwarded-For: two entries.
CLIENT_XFF = "1.2.3.4, 5.6.7.8"
NAVIGATION = (("Accept", "text/html"), ("Sec-Fetch-Mode", "navigate"))
FETCH = (("Accept", "application/json"), ("Sec-Fetch-Mode", "cors"))
# The stubs (gate_probe_sandbox) answer with what front received in these.
STUB_XFF, STUB_TOKEN, STUB_COOKIE = "X-Probe-Xff", "X-Probe-Token", "X-Probe-Cookie"
# The stub front lets a request with this header through (200), so it
# reaches the stub echo app. Only the throwaway's stub front reads it.
STUB_PASS = ("X-Gate-Probe", "pass")
APP_COOKIE = "app_probe"
# Cookies front reads, sent among an app's own (one with a stray quote).
FRONT_COOKIES = (("__Host-bm-gate", "g"), ("__Host-nbm-s-probe", "s"))
MIXED_COOKIES = f'{APP_COOKIE}=1; __Host-bm-gate=g; {APP_COOKIE}_2="x; bare; __Host-nbm-s-probe=s; z=2'
# The realm the throwaway's stub front redirects every navigation to.
STUB_ISSUER = "https://auth-probe.boxmunge.invalid/r/gate-probe"
SIGN_IN_REQUIRED = "sign_in_required"
GATE_CALLBACK = "/__boxmunge/gate/callback"
# Revert the Caddy approval. No boxmunge command does this yet: the text is
# defined here alone, so naming the command is a one-line change.
REVERT_HINT = ("revert the Caddy approval (no boxmunge command reverts one yet: report the Caddy "
               "digest that `boxmunge supply-chain` shows, and keep identity deploys stopped)")
XFF_FIX = "check the trusted-CDN setting (cdn_trust) and redeploy."
_COUNT = {0: "no", 1: "one", 2: "two", 3: "three"}

# Contract §7.1 request vectors: (number, Cookie lines, cookies the app must get).
COOKIE_VECTORS: tuple[tuple[int, tuple[str, ...], tuple[tuple[str, str], ...]], ...] = (
    (2, ("a=1; __Host-bm-gate=abc; b=2",), (("a", "1"), ("b", "2"))),
    (4, ("a=1;   __Host-bm-gate  =abc ;b=2",), (("a", "1"), ("b", "2"))),
    (5, ("__Host-bm-gate-txn=x; __Host-bm-gate=y",), ()),
    (7, ("__host-bm-gate=1; __HOST-BM-GATE=2",), (("__host-bm-gate", "1"), ("__HOST-BM-GATE", "2"))),
    (8, ("a=1; __Host-bm-gate=x", "__Host-bm-gate-txn=y; b=2"), (("a", "1"), ("b", "2"))),
    (9, ('a="x;__Host-bm-gate=y"',), (("a", '"x'),)),
)


@dataclass(frozen=True)
class Problem:
    check: str
    message: str


@dataclass(frozen=True)
class GateTarget:
    host: str
    path: str
    route_id: str
    issuer: str   # the realm's issuer, whose /authorize a navigation must be sent to

    @property
    def where(self) -> str:
        return f"https://{self.host}{self.path}"


@dataclass(frozen=True)
class AuthTarget:
    auth_host: str
    realm: str

    @property
    def issuer(self) -> str:
        return f"https://{self.auth_host}/r/{self.realm}"


Judge = Callable[[Response], list[Problem]]
Step = tuple[Request, Judge]


def run_steps(transport: Callable[[list[Request]], list[Response]], steps: Sequence[Step]) -> list[Problem]:
    """Send every step's request in one batch and judge each answer."""
    if not steps:
        return []
    responses = transport([req for req, _ in steps])
    if len(responses) != len(steps):
        raise RuntimeError(f"the gate probe sent {len(steps)} requests but got {len(responses)} answers")
    return [p for (_, judge), resp in zip(steps, responses) for p in judge(resp)]


def _no_answer(check: str, where: str, resp: Response) -> Problem:
    return Problem(check, f"{check} check: no answer from Caddy for {where} ({resp.error}). Fix: make "
                          f"sure Caddy runs and serves a certificate for the host (its DNS points at "
                          f"this box), then redeploy.")


def _front_refusal(check: str, where: str, resp: Response) -> Problem | None:
    """The problem a refusal by front (or Caddy's gate) names, or None."""
    body = resp.body
    if resp.status == 403 and not body.strip():
        return Problem(FILE_PLACEHOLDER,
                       f"{FILE_PLACEHOLDER} check: the identity service refused Caddy's proxy token "
                       f"(403) for {where}, so it refuses every gated request (fails closed). Either "
                       f"this Caddy build doesn't expand {{file.*}} placeholders, so the X-Idp-Proxy "
                       f"header goes out empty, or Caddy's token file is not the identity service's "
                       f"token. Fix: if the Caddy approval changed, {REVERT_HINT}; otherwise "
                       f"restart Caddy so it reads the current token.")
    if resp.status in (400, 503) and ("misconfigured" in body or resp.status == 400):
        return Problem(XFF, f"{XFF} check: the identity service refused {where} as misconfigured "
                            f"({resp.status}): Caddy sent it several (or no) X-Forwarded-For entries, "
                            f"or an X-Forwarded-Proto other than https. Fix: {XFF_FIX}")
    if resp.status == 503 and "isn't set up yet" in body:
        return Problem(check, f"{check} check: the identity service doesn't know the gated route "
                              f"{where} (503, not set up). Fix: run sudo boxmunge-server identity "
                              f"reconcile <realm>, then redeploy.")
    if resp.status == 503 and "being restored" in body:
        return Problem(check, f"{check} check: sign-in for {where} is paused while the realm is "
                              f"restored (503). Fix: finish the realm's restore, then redeploy.")
    if resp.status == 503 and "unavailable right now" in body:
        return Problem(check, f"{check} check: Caddy could not reach the identity service for "
                              f"{where} (503). Fix: start the identity service, then redeploy.")
    if resp.status == 503:
        return Problem(check, f"{check} check: the identity service failed for {where} (503: "
                              f"{body.strip()[:120]!r}). Fix: check the identity service's health, "
                              f"then redeploy.")
    return None


def gate_steps(target: GateTarget) -> list[Step]:
    """A navigation and a non-navigation request with no cookie, each with
    the client's own two-entry X-Forwarded-For."""
    steps = []
    for nav, expected in ((True, 302), (False, 401)):
        headers = (*(NAVIGATION if nav else FETCH), ("X-Forwarded-For", CLIENT_XFF))
        steps.append((Request(target.host, target.path, headers), _gate_judge(target, nav, expected)))
    return steps


def _gate_judge(target: GateTarget, nav: bool, expected: int) -> Judge:
    kind = "a navigation" if nav else "a non-navigation request"

    def judge(resp: Response) -> list[Problem]:
        if resp.error:
            return [_no_answer(GATE_ANSWER, target.where, resp)]
        if resp.status == expected:
            return _exact_problems(target, kind, resp, nav)
        if resp.status in range(200, 300):
            return [Problem(GATE_ANSWER, f"{GATE_ANSWER} check: {kind} with no sign-in reached "
                                         f"{target.where} ({resp.status}): the gate is not in front "
                                         f"of this route. Fix: remove any caddy.override.conf for the "
                                         f"project and redeploy; nothing gated may go live like this.")]
        refusal = _front_refusal(GATE_ANSWER, target.where, resp)
        if refusal is not None:
            return [refusal]
        return [Problem(GATE_ANSWER, f"{GATE_ANSWER} check: {kind} with no sign-in to {target.where} "
                                     f"got {resp.status}, not the identity service's {expected}. Fix: "
                                     f"check the identity service's health and the project's site "
                                     f"file, then redeploy.")]
    return judge


def _exact_problems(target: GateTarget, kind: str, resp: Response, nav: bool) -> list[Problem]:
    """Front's 302 or 401 is only front's when it says what front says."""
    fix = ("Fix: the gated route must reach the identity service through the generated gate "
           "lines; remove any caddy.override.conf and redeploy, and check the realm with "
           "boxmunge identity status.")
    if nav:
        location = resp.header("Location") or ""
        parts = urlsplit(location)
        want = f"{target.issuer}/authorize"
        callback = parse_qs(parts.query).get("redirect_uri", [])
        if f"{parts.scheme}://{parts.netloc}{parts.path}" != want or parts.fragment \
                or callback != [f"https://{target.host}{GATE_CALLBACK}"]:
            return [Problem(GATE_ANSWER, f"{GATE_ANSWER} check: {kind} with no sign-in to {target.where} "
                                         f"was sent to {location[:200]!r}, not to {want} with redirect_uri "
                                         f"https://{target.host}{GATE_CALLBACK}. {fix}")]
        return []
    try:
        error = json.loads(resp.body).get("error")
    except (ValueError, AttributeError):
        error = None
    if error != SIGN_IN_REQUIRED:
        return [Problem(GATE_ANSWER, f"{GATE_ANSWER} check: {kind} with no sign-in to {target.where} got "
                                     f"401 without the identity service's error {SIGN_IN_REQUIRED} "
                                     f"({resp.body.strip()[:120]!r}). {fix}")]
    return []


def issuer_steps(target: AuthTarget) -> list[Step]:
    req = Request(target.auth_host, f"/r/{target.realm}/.well-known/openid-configuration",
                  (("Accept", "application/json"), ("X-Forwarded-For", CLIENT_XFF)))
    return [(req, _issuer_judge(target, req))]


def _issuer_judge(target: AuthTarget, req: Request) -> Judge:
    where = f"https://{req.host}{req.path}"

    def judge(resp: Response) -> list[Problem]:
        if resp.error:
            return [_no_answer(ISSUER, where, resp)]
        if resp.status != 200:
            refusal = _front_refusal(ISSUER, where, resp)
            return [refusal or Problem(ISSUER, f"{ISSUER} check: {where} answered {resp.status}, not "
                                               f"the discovery document. Fix: check the identity "
                                               f"service's health and that the realm exists (sudo "
                                               f"boxmunge-server identity reconcile {target.realm}).")]
        try:
            issuer = json.loads(resp.body).get("issuer")
        except (ValueError, AttributeError):
            issuer = None
        if issuer != target.issuer:
            return [Problem(ISSUER, f"{ISSUER} check: {where} names issuer {issuer!r}, not "
                                    f"{target.issuer}. Fix: the auth host must reach the identity "
                                    f"service with its Host kept; run sudo boxmunge-server identity "
                                    f"reconcile {target.realm}, then redeploy.")]
        return []
    return judge


# The stub-only checks: what front received, as the stub front reflects it.

def xff_problems(resp: Response, where: str) -> list[Problem]:
    value = resp.header(STUB_XFF) or ""
    entries = [e.strip() for e in value.split(",") if e.strip()]
    if len(entries) != 1:
        count = _COUNT.get(len(entries), str(len(entries)))
        noun = "entry" if len(entries) == 1 else "entries"
        return [Problem(XFF, f"{XFF} check ({where}): Caddy sent {count} X-Forwarded-For {noun} to the "
                             f"identity service; {XFF_FIX}")]
    entry = entries[0]
    try:
        ipaddress.ip_address(entry)
    except ValueError:
        return [Problem(XFF, f"{XFF} check ({where}): Caddy sent X-Forwarded-For {entry!r}, not an "
                             f"address, to the identity service; {XFF_FIX}")]
    if entry in {e.strip() for e in CLIENT_XFF.split(",")}:
        return [Problem(XFF, f"{XFF} check ({where}): Caddy passed the client's own X-Forwarded-For "
                             f"({entry}) to the identity service instead of the connecting address; "
                             f"{XFF_FIX}")]
    return []


def token_problems(resp: Response, token: str, where: str) -> list[Problem]:
    value = resp.header(STUB_TOKEN) or ""
    if value == token:
        return []
    if not value.strip() or value.lstrip().startswith("{"):
        return [Problem(FILE_PLACEHOLDER,
                        f"{FILE_PLACEHOLDER} check ({where}): This Caddy build doesn't expand {{file.*}} "
                        f"placeholders, so the proxy token header goes out empty and the identity "
                        f"service refuses every gated request (fails closed). Fix: {REVERT_HINT}.")]
    return [Problem(FILE_PLACEHOLDER,
                    f"{FILE_PLACEHOLDER} check ({where}): the X-Idp-Proxy header Caddy sent is not the "
                    f"token file's contents, so the identity service refuses every gated request "
                    f"(fails closed). Fix: {REVERT_HINT}.")]


def reflected(judge: Judge, token: str, where: str) -> Judge:
    """`judge`, plus the X-Forwarded-For and token checks on the stub front's answer."""
    def both(resp: Response) -> list[Problem]:
        problems = judge(resp)
        if resp.error:
            return problems
        return problems + xff_problems(resp, where) + token_problems(resp, token, where)
    return both


def front_path_steps(host: str, token: str) -> list[Step]:
    """`/__boxmunge/gate/*` on a gate host: proxied to front with one
    X-Forwarded-For address and the token (the stub answers 401)."""
    req = Request(host, "/__boxmunge/gate/probe", (*FETCH, ("X-Forwarded-For", CLIENT_XFF)))
    where = f"https://{host}{req.path}"

    def judge(resp: Response) -> list[Problem]:
        if resp.error:
            return [_no_answer(GATE_ANSWER, where, resp)]
        if resp.status != 401:
            return [Problem(GATE_ANSWER, f"{GATE_ANSWER} check: {where} answered {resp.status}, not "
                                         f"the identity service's 401: Caddy did not proxy the gate's "
                                         f"own paths to it. Fix: {REVERT_HINT}.")]
        return []
    return [(req, reflected(judge, token, where))]


def stub_steps(gate: Sequence[GateTarget], auth: Sequence[AuthTarget], token: str) -> list[Step]:
    """Every check through a throwaway Caddy whose front and app are stubs."""
    steps: list[Step] = []
    for target in gate:
        # The stub front sends every navigation to the stub realm's /authorize.
        stubbed = replace(target, issuer=STUB_ISSUER)
        steps += [(req, reflected(j, token, target.where)) for req, j in gate_steps(stubbed)]
    for host in sorted({t.host for t in gate}):
        steps += front_path_steps(host, token)
    for target in auth:
        steps += [(req, reflected(j, token, target.issuer)) for req, j in issuer_steps(target)]
    return steps


def live_steps(gate: Sequence[GateTarget], auth: Sequence[AuthTarget]) -> list[Step]:
    """The checks the box's own Caddy and front can answer."""
    steps: list[Step] = []
    for target in gate:
        steps += gate_steps(target)
    for target in auth:
        steps += issuer_steps(target)
    return steps


# Cookie strip (stub only).

def set_cookie_name(line: str) -> str | None:
    """The cookie name a browser takes from a Set-Cookie line (RFC 6265
    §5.2), or None when the browser ignores the line."""
    pair = line.split(";", 1)[0]
    if "=" not in pair:
        return None
    name = pair.split("=", 1)[0].strip(" \t")
    return name or None


def cookie_pairs(header: str) -> list[tuple[str, str]]:
    """The cookies in a Cookie value as the app reads it (several lines
    joined with ',', as the echo reflects them), whitespace around names
    and values ignored."""
    pairs = []
    for piece in header.replace(",", ";").split(";"):
        if "=" in piece:
            name, value = piece.split("=", 1)
            if name.strip(" \t"):
                pairs.append((name.strip(" \t"), value.strip(" \t")))
    return pairs


def _strip_fault(where: str, detail: str, *, leak: bool = True) -> Problem:
    what = "gate cookies may reach apps" if leak else "the strip removes cookies that are the app's"
    return Problem(COOKIE_STRIP, f"{COOKIE_STRIP} check ({where}): {detail}: {what}; {REVERT_HINT}.")


def cookie_steps(target: GateTarget) -> list[Step]:
    """Contract §7.1 vectors 2, 4, 5, 7, 8 and 9 sent through the gate (the
    stub front lets them pass) to the stub echo app."""
    steps: list[Step] = []
    for number, lines, expected in COOKIE_VECTORS:
        headers = (STUB_PASS, *FETCH, *(("Cookie", line) for line in lines))
        steps.append((Request(target.host, target.path, headers),
                      _cookie_judge(target, number, expected)))
    return steps


def _cookie_judge(target: GateTarget, number: int, expected: tuple[tuple[str, str], ...]) -> Judge:
    where = f"{target.where}, contract vector {number}"

    def judge(resp: Response) -> list[Problem]:
        if resp.error:
            return [_no_answer(COOKIE_STRIP, where, resp)]
        if resp.status != 200:
            return [_strip_fault(where, f"the request did not reach the stub app ({resp.status}), "
                                        f"so the strip could not be checked")]
        problems = []
        got = cookie_pairs(resp.body)
        leaked = sorted({n for n, _ in got if n in GATE_COOKIES})
        if leaked:
            problems.append(_strip_fault(where, f"the app received {', '.join(leaked)}"))
        elif sorted(got) != sorted(expected):
            problems.append(_strip_fault(where, f"the app received {resp.body.strip()!r}, not exactly "
                                                f"{'; '.join(f'{n}={v}' for n, v in expected) or 'no cookies'}"
                                                f" (other cookies must pass unchanged)", leak=False))
        names = [set_cookie_name(line) for line in resp.all("Set-Cookie")]
        planted = sorted({n for n in names if n in GATE_COOKIES})
        if planted:
            problems.append(_strip_fault(where, f"a Set-Cookie from the app for {', '.join(planted)} "
                                                f"reached the browser"))
        if APP_COOKIE not in names:
            problems.append(_strip_fault(where, f"the app's own Set-Cookie ({APP_COOKIE}) did not "
                                                f"reach the browser", leak=False))
        return problems
    return judge


# Cookies to front (stub only).

def front_cookie_steps(gate: GateTarget, auth: AuthTarget) -> list[Step]:
    """Front's cookies among an app's own, on each of the three ways a
    request reaches the stub front, which reflects the Cookie it got."""
    steps: list[Step] = []
    for host, path in ((gate.host, gate.path), (gate.host, "/__boxmunge/gate/probe"),
                       (auth.auth_host, f"/r/{auth.realm}/.well-known/openid-configuration")):
        steps.append((Request(host, path, (*FETCH, ("Cookie", MIXED_COOKIES))),
                      _front_cookie_judge(f"https://{host}{path}")))
    return steps


def _front_cookie_judge(where: str) -> Judge:
    def judge(resp: Response) -> list[Problem]:
        if resp.error:
            return [_no_answer(FRONT_COOKIE, where, resp)]
        value = resp.header(STUB_COOKIE)
        if value is None:
            return [Problem(FRONT_COOKIE, f"{FRONT_COOKIE} check ({where}): the request did not reach the "
                                          f"stub identity service ({resp.status}), so the cookies it "
                                          f"gets could not be checked; {REVERT_HINT}.")]
        if cookie_pairs(value) != list(FRONT_COOKIES):
            want = "; ".join(f"{n}={v}" for n, v in FRONT_COOKIES)
            return [Problem(FRONT_COOKIE, f"{FRONT_COOKIE} check ({where}): Caddy sent the identity "
                                          f"service the cookies {value!r}, not exactly {want!r}; "
                                          f"{REVERT_HINT}.")]
        return []
    return judge
