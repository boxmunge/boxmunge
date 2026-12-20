# SPDX-License-Identifier: Apache-2.0
"""Static passkey pages and a narrow apid relay. No plugin assets are served."""
from __future__ import annotations

import hmac
import html
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
from concurrent.futures import Future
from datetime import datetime, timezone
from socketserver import TCPServer
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from gate.client import APID_TIMEOUT, ApidRefused, AppearanceUnreadable
from gate.security import (CSRF_COOKIE, CSP, SESSION_COOKIE, WALL_COOKIE, LOGIN_COOKIE, Limits, check_csrf,
                           cookie, proof, read_cookie)

ASSETS = Path(__file__).parent / "static"
GENERATED_ASSETS = frozenset(json.loads((ASSETS / "assets.json").read_text()))
APPEARANCE_TTL = 5.0
APPEARANCE_WAIT_TIMEOUT = 1.0
BUILTIN_THEMES = frozenset(json.loads((ASSETS / "themes.json").read_text())["themes"])
THEME_ASSET_PATHS = frozenset({"/theme/tokens.css", "/theme/fonts.css", "/theme/fonts/*.woff2"})
DEFAULT_APPEARANCE = {"theme": "graphite", "mode": "dark"}
# Apid side: boxmunge-apid --gate serves only this container, MAX_CONNECTIONS
# (16) at once, under TasksMax=32. Owner and screen checks get 4 each and
# ceremonies get 8, so no class can use another's reserved capacity.
# Raising these would need apid's bound and its TasksMax raised in step.
APID_SLOTS = 8
# A page load fans out (the dashboard starter: ~30 assets, one forward-auth
# each, all on one cookie). Concurrent checks of one cookie share a single
# apid call (SingleFlight below), so a burst costs one slot, not thirty:
# apid serialises every check on its session-store lock, so queueing them
# here only stacked lock turns until the slot wait below ran out (503s on an
# owner's first load). Other overflow still queues for a free slot; only a
# stalled apid or a flood of distinct cookies runs this wait out.
APID_SLOT_WAIT = 3.0
# A request sharing another's check waits as long as that check can take (slot
# wait plus the apid socket timeout), so it never fails where the shared call
# would have succeeded; this stays under the 15 s request watchdog.
SHARED_CHECK_WAIT = APID_SLOT_WAIT + APID_TIMEOUT
# A forward-auth 503 reaches the browser as the asset's response, so it says
# what happened in plain words.
BUSY_TEXT = (b"This box is busy checking sign-ins right now. Nothing changed; "
             b"reload the page in a few seconds.")
# Accepted connections per listener. Each in-flight request is one handler
# thread (deadlines share one reaper thread), so both listeners plus the main,
# forward and reaper threads fit the container's pids_limit of 64 with room:
# 3 + 32 + 16 = 51. The forward-auth listener takes two full page fan-outs at
# once; the login listener serves one person's ceremonies and pages.
FORWARD_CONNECTIONS = 32
MAIN_CONNECTIONS = 16
# Past the bound, the accept loop waits for a slot and the kernel backlog
# holds new connections, so a burst is served late rather than dropped. Only
# a bound still full after this wait closes the connection.
ACCEPT_WAIT = 2.0
# Access records are written in one os.write of at most PIPE_BUF bytes, which
# a pipe (the container's stdout) appends atomically: lines never interleave.
ACCESS_LOG_FD = 1
ACCESS_LOG_MAX = 4096


def accepts_html(value):
    for entry in value.split(","):
        media, *parameters = entry.split(";")
        if media.strip().lower() != "text/html":
            continue
        try:
            quality = next((float(part.partition("=")[2]) for part in parameters
                            if part.partition("=")[0].strip().lower() == "q"), 1)
        except ValueError:
            continue
        if 0 < quality <= 1:
            return True
    return False


FONT_FACE = re.compile(
    r'@font-face \{ font-family: "[A-Za-z][A-Za-z0-9 -]{0,63}"; font-weight: [1-9]00(?: [1-9]00)?; '
    r'font-style: (?:normal|italic); font-display: swap; '
    r'src: url\("(fonts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.woff2)"\) format\("woff2"\); \}')


def font_references(fonts):
    """The woff2 files a compiled fonts.css names. The installer writes one
    @font-face line per font in exactly this shape (theme_package.check_fonts),
    so anything else, such as @import, another at-rule, a CSS escape or a url()
    outside fonts/, is refused rather than served on the sign-in origin."""
    lines = fonts.split("\n")
    if lines[-1] != "" or len(lines) > 9:
        raise ValueError("Invalid compiled theme font references")
    names = []
    for line in lines[:-1]:
        match = FONT_FACE.fullmatch(line)
        if match is None:
            raise ValueError("Invalid compiled theme font references")
        names.append(match.group(1))
    return names


def _not_expired(value):
    """A reused screen check never outlives the screen's own expiry."""
    try:
        return datetime.fromisoformat(value) > datetime.now(timezone.utc)
    except (TypeError, ValueError):
        return False


SCREEN_CHECK_TTL = 2.0  # seconds a successful screen check is reused
SCREEN_CHECK_CACHE = 256


class UpstreamBusy(ValueError):
    """One class of gate traffic has filled its apid allowance."""


class GateContractError(RuntimeError):
    """A server-owned response or template is broken, not the browser request."""


class SingleFlight:
    """Concurrent identical sign-in checks share one apid call. Nothing
    outlives the call: the key is dropped before the answer is handed out, so
    the next request asks apid again. A revoke is seen by the next request
    that starts after it, as without sharing, and failures are never kept:
    every waiter gets the error the calling request got."""

    def __init__(self):
        self._lock = threading.Lock()
        self._calls = {}

    def run(self, key, call):
        with self._lock:
            pending = self._calls.get(key)
            leader = pending is None
            if leader:
                pending = self._calls[key] = Future()
        if not leader:
            try:
                return pending.result(timeout=SHARED_CHECK_WAIT)
            except TimeoutError:
                if pending.done():
                    # The call itself may have failed with a socket
                    # TimeoutError; hand that error on, not a wait limit.
                    return pending.result()
                raise UpstreamBusy("Gate request capacity is busy. Retry shortly.") from None
        try:
            result = call()
        except BaseException as exc:
            self._drop(key)
            pending.set_exception(exc)
            raise
        self._drop(key)
        pending.set_result(result)
        return result

    def _drop(self, key):
        with self._lock:
            del self._calls[key]  # only the leader drops its own key


class Gate:
    def __init__(self, config, apid, proof_key, proxy_token):
        self.auth_host, self.hosts = config["auth_host"], config["hosts"]
        self.apid, self.proof_key, self.proxy_token = apid, proof_key, proxy_token
        self.limits = Limits()
        # Both listeners share the 16-slot apid-gate socket. Bound each class
        # before opening a connection, preserving capacity for each purpose.
        self.auth_slots = threading.BoundedSemaphore(APID_SLOTS // 2)
        self.wall_slots = threading.BoundedSemaphore(APID_SLOTS // 2)
        self.ceremony_slots = threading.BoundedSemaphore(APID_SLOTS)
        self._checks = SingleFlight()
        self._screen_ok, self._screen_ok_lock = {}, threading.Lock()
        self._appearance_lock = threading.Lock()
        self._appearance_value, self._appearance_until = None, 0.0
        self._appearance_pending = None
        self._appearance_stalled = False
        self._theme_assets = {}
        self._theme_failure = None

    def _apid(self, operation, params):
        slots = (self.auth_slots if operation == "session.check" else
                 self.wall_slots if operation == "wall.check" else self.ceremony_slots)
        if not slots.acquire(timeout=APID_SLOT_WAIT):
            raise UpstreamBusy("Gate request capacity is busy. Retry shortly.")
        try:
            return self.apid(operation, params)
        finally:
            slots.release()

    def check(self, operation, host, secret):
        """An owner (session.check) or screen (wall.check) check, shared by
        every concurrent request carrying the same cookie for the same host."""
        key = (operation, host, hashlib.sha256(secret.encode()).digest())
        if operation != "wall.check":
            return self._checks.run(key, lambda: self._apid(operation, {"host": host, "session": secret}))
        # A screen loads many static files at once, each needing this check. A
        # successful answer is reused for SCREEN_CHECK_TTL seconds, so ending or
        # revoking a screen takes effect within that many seconds; a reused check is dropped once
        # the screen has expired. Failures and owner checks are never kept.
        now = time.monotonic()
        with self._screen_ok_lock:
            hit = self._screen_ok.get(key)
            if hit is not None and now < hit[0] and _not_expired(hit[1].get("expires")):
                return dict(hit[1])
        result = self._checks.run(key, lambda: self._apid(operation, {"host": host, "session": secret}))
        if isinstance(result, dict):
            with self._screen_ok_lock:
                self._screen_ok = {k: v for k, v in self._screen_ok.items() if v[0] > now}
                if len(self._screen_ok) < SCREEN_CHECK_CACHE:
                    self._screen_ok[key] = (now + SCREEN_CHECK_TTL, dict(result))
        return result

    def appearance(self):
        try:
            return self._cached_appearance()
        except AppearanceUnreadable:
            return dict(DEFAULT_APPEARANCE)

    def _cached_appearance(self):
        # Anonymous loads share at most one ceremony allocation, leaving the
        # rest available and preserving the shared 16-connection bound.
        with self._appearance_lock:
            if self._appearance_value is not None and time.monotonic() < self._appearance_until:
                return dict(self._appearance_value)
            pending = self._appearance_pending
            refresh = pending is None
            if refresh:
                self._appearance_pending = pending = Future()
                self._appearance_stalled = False
        if not refresh:
            try:
                return dict(pending.result(timeout=APPEARANCE_WAIT_TIMEOUT))
            except TimeoutError:
                if pending.done():
                    # The RPC itself may have failed with a socket TimeoutError.
                    # Preserve that error instead of treating it as a wait limit.
                    return dict(pending.result())
                with self._appearance_lock:
                    warn = self._appearance_pending is pending and not self._appearance_stalled
                    if warn:
                        self._appearance_stalled = True
                    value = self._appearance_value
                if warn:
                    logging.getLogger(__name__).warning(
                        "Appearance refresh stalled; serving the last known-good value or initial default.")
                return dict(value if value is not None else DEFAULT_APPEARANCE)
        assets = {}
        try:
            result = self._apid("appearance.get", {})
            remedy = "Inspect the apid service and matching gate release."
            if not isinstance(result, dict):
                raise GateContractError(f"Apid appearance response must be an object. {remedy}")
            try:
                value = {"theme": result["theme"], "mode": result["mode"]}
            except KeyError as exc:
                raise GateContractError(f"Apid appearance response is missing field {exc.args[0]!r}. {remedy}") from exc
            for field, item in value.items():
                if not isinstance(item, str):
                    raise GateContractError(f"Apid appearance field {field!r} must be a string. {remedy}")
            if value["theme"] not in BUILTIN_THEMES:
                identity = value["theme"]
                try:
                    assets = self._load_theme(identity)
                    self._theme_failure = None
                except (OSError, UpstreamBusy) as exc:
                    with self._appearance_lock:
                        previous = self._appearance_value
                        keep = previous is not None and previous["theme"] == identity
                        if keep:
                            assets = self._theme_assets
                    action = "serving the last known-good theme" if keep else "showing the default"
                    if self._theme_failure != (identity, "transient"):
                        logging.getLogger(__name__).warning(
                            "Theme %r refresh unavailable; %s. Run sudo boxmunge-server health: %s",
                            identity, action, exc)
                    self._theme_failure = (identity, "transient")
                    if not keep:
                        value["theme"] = DEFAULT_APPEARANCE["theme"]
                except ValueError as exc:
                    if self._theme_failure != (identity, "broken"):
                        logging.getLogger(__name__).warning(
                            "Theme %r could not be loaded; showing the default. Run sudo boxmunge-server ui theme list: %s",
                            identity, exc)
                    self._theme_failure = (identity, "broken")
                    value["theme"] = DEFAULT_APPEARANCE["theme"]
            else:
                self._theme_failure = None
        except BaseException as exc:
            with self._appearance_lock:
                self._appearance_pending = None
            pending.set_exception(exc)
            raise
        else:
            with self._appearance_lock:
                self._theme_assets = assets
                self._appearance_value = value
                self._appearance_until = time.monotonic() + APPEARANCE_TTL
                self._appearance_pending = None
            pending.set_result(value)
            return dict(value)

    def _load_theme(self, identity):
        catalog = self._apid("themes.list", {})
        if (not isinstance(catalog, dict) or not isinstance(catalog.get("themes"), list)
                or any(not isinstance(r, dict) or not isinstance(r.get("id"), str) for r in catalog["themes"])):
            raise ValueError("Invalid theme catalog from apid")
        record = next((r for r in catalog["themes"] if r["id"] == identity), None)
        if record is None or record.get("error") or record.get("builtin"):
            raise ValueError("Selected custom theme is missing or broken")
        assets = {}
        for name in ("tokens.css", "fonts.css"):
            assets["/theme/" + name] = self._apid("themes.asset", {"id": identity, "asset": name})
        names = font_references(assets["/theme/fonts.css"][0].decode("utf-8"))
        for name in set(names):
            assets["/theme/" + name] = self._apid("themes.asset", {"id": identity, "asset": name})
        return assets

    def page(self):
        value = self.appearance()
        page = (ASSETS / "index.html").read_text()
        marker = 'data-theme="graphite" data-mode="dark"'
        if page.count(marker) != 1:
            raise GateContractError("Gate page needs exactly one appearance marker. Restore gate/static/index.html from this release.")
        if value["theme"] not in BUILTIN_THEMES:
            page = page.replace('</head>', '<link rel="stylesheet" href="/theme/tokens.css">'
                                '<link rel="stylesheet" href="/theme/fonts.css"></head>')
        return page.replace(marker,
            'data-theme="' + html.escape(value["theme"], quote=True) + '" data-mode="' +
            html.escape(value["mode"], quote=True) + '"').encode()

    def login_redirect(self, host):
        nonce = secrets.token_urlsafe(32)
        binding = hashlib.sha256(nonce.encode()).hexdigest()
        return 303, {"Location": f"https://{self.auth_host}/login?" + urlencode({"host": host, "nonce_hash": binding}),
                     "Set-Cookie": cookie(LOGIN_COOKIE, nonce, same_site="Lax", max_age=300)}, b""

    def signed_out(self, host, headers):
        if "Sec-Purpose" in headers:
            return 401, {}, b"Signed out. Open the dashboard to sign in again."
        mode, destination = headers.get("Sec-Fetch-Mode"), headers.get("Sec-Fetch-Dest")
        legacy_html = (not any(key.lower().startswith("sec-fetch-") for key in headers)
                       and accepts_html(headers.get("Accept", "")))
        if mode == "navigate" and destination == "document" or legacy_html:
            return self.login_redirect(host)
        return 401, {}, b"Signed out. Open the dashboard to sign in again."

    def forward_auth(self, host, headers):
        # Caddy supplies the original method. A sibling project's page
        # cannot mint proofs through hidden requests carrying UI cookies.
        original = headers.get("X-Forwarded-Method", "GET")
        origin = headers.get("Origin")
        site = headers.get("Sec-Fetch-Site")
        mode = headers.get("Sec-Fetch-Mode")
        if ((origin is not None and origin != "https://" + host)
                or (original not in ("GET", "HEAD") and origin != "https://" + host)
                or (site not in (None, "same-origin") and mode != "navigate")):
            return 403, {}, b"Cross-origin UI request refused. Open the dashboard directly and try again."
        session = read_cookie(headers, SESSION_COOKIE)
        screen = read_cookie(headers, WALL_COOKIE)
        from gate.wall_paths import screen_only
        uris = headers.get_all("X-Forwarded-Uri", []) if hasattr(headers, "get_all") else [headers.get("X-Forwarded-Uri")]
        if screen_only(uris):
            # Screen routes act as the screen only; an owner session in the same browser is ignored.
            if not screen:
                return 403, {}, b"Open this status screen from its pairing link."
            from gate.security import wall_forward
            return wall_forward(self, host, headers, screen)
        if len(session) != 43:
            if screen:
                from gate.security import wall_forward
                return wall_forward(self, host, headers, screen)
            return self.signed_out(host, headers)
        try:
            result = self.check("session.check", host, session)
            if result["plugin"] != self.hosts.get(host):
                raise ValueError("Plugin host changed. Sign in again.")
        except ApidRefused as exc:
            return 503, {}, str(exc)[:300].encode()
        except OSError:
            return 503, {}, b"The gate cannot reach apid. Inspect systemctl status boxmunge-apid-gate.service over SSH."
        except UpstreamBusy:
            raise
        except ValueError:
            if screen:
                from gate.security import wall_forward
                return wall_forward(self, host, headers, screen)
            return self.signed_out(host, headers)
        return 200, {"X-Boxmunge-Session-Proof": proof(self.proof_key, session, result["plugin"])}, b""

    def handle(self, method, target, headers, body):
        host = headers.get("Host", "")
        if (not hmac.compare_digest(headers.get("X-Gate-Proxy", ""), self.proxy_token)
                or host not in (self.auth_host, *self.hosts)):
            return 403, {}, b"Gate proxy or host is not trusted. Inspect the Caddy gate configuration."
        path, query = urlsplit(target).path, parse_qs(urlsplit(target).query, max_num_fields=8)
        if method == "GET" and path == "/forward-auth":
            try:
                return self.forward_auth(host, headers)
            except UpstreamBusy:
                return 503, {"Retry-After": "3"}, BUSY_TEXT
        if method in ('GET', 'HEAD') and host in self.hosts:
            from gate.wall_paths import WALL_LEAVE_PATH
            if path == WALL_LEAVE_PATH:
                return 303, {'Location': '/', 'Set-Cookie': cookie(WALL_COOKIE, '', clear=True)}, b''
            if path == '/__boxmunge/wall/session.js':
                return 200, {'Content-Type': 'text/javascript'}, (ASSETS / 'wall-session.js').read_bytes()
            if path == '/__boxmunge/wall/footer':
                from gate.security import wall_footer
                return 200, {'Content-Type': 'text/html; charset=utf-8'}, wall_footer()
        if method == "GET" and path == "/__boxmunge/wall" and host in self.hosts:
            from gate.security import wall_exchange
            return wall_exchange(self, host, headers, query)
        if method == "GET" and path == "/__boxmunge/session" and host in self.hosts:
            values = query.get("code", [])
            if len(values) != 1 or len(values[0]) > 128:
                raise ValueError("Login code is missing. Sign in again.")
            self.limits.attempt(headers.get("X-Real-IP", "unknown"), "exchange")
            nonce = read_cookie(headers, LOGIN_COOKIE)
            if len(nonce) != 43:
                return 400, {"Content-Type": "text/html; charset=utf-8"}, (
                    b'<!doctype html><html lang="en"><meta charset="utf-8">'
                    b'<title>Sign in again</title><h1>Sign in again</h1>'
                    b'<p>This login link belongs to the browser that opened the dashboard. '
                    b'Open this dashboard here to start a new login.</p>'
                    b'<p><a href="/">Sign in again</a></p></html>')
            result = self._apid("session.exchange", {"host": host, "code": values[0],
                                                  "nonce_hash": hashlib.sha256(nonce.encode()).hexdigest()})
            return 200, {"Content-Type": "text/html; charset=utf-8", "Set-Cookie": [cookie(SESSION_COOKIE, result["session"]), cookie(LOGIN_COOKIE, "", clear=True, same_site="Lax")]}, (ASSETS / "session.html").read_bytes()
        if method == "GET" and path == "/__boxmunge/session.js" and host in self.hosts:
            return 200, {"Content-Type": "text/javascript"}, (ASSETS / "session.js").read_bytes()
        if method == "POST" and path == "/__boxmunge/logout" and host in self.hosts:
            check_csrf(headers, host)
            self._apid("session.logout", {"session": read_cookie(headers, SESSION_COOKIE)})
            return 200, {"Set-Cookie": cookie(SESSION_COOKIE, "", clear=True)}, b"{}"
        if method == "GET" and path == "/__boxmunge/csrf" and host in self.hosts:
            self._apid("session.check", {"host": host, "session": read_cookie(headers, SESSION_COOKIE)})
            token = secrets.token_urlsafe(32)
            return 200, {"Set-Cookie": cookie(CSRF_COOKIE, token)}, json.dumps({"csrf": token}).encode()
        if host != self.auth_host:
            return 404, {}, b"No gate page here. Open your dashboard to sign in."
        if method == "GET" and path.startswith("/theme/"):
            self.appearance()
            with self._appearance_lock:
                asset = self._theme_assets.get(path)
            if asset is None:
                return 404, {}, b"Unknown selected theme asset."
            raw, mime = asset
            return 200, {"Content-Type": mime}, raw
        if method == "GET" and (path in ("/gate.js", "/gate.css", "/appearance.js") or path[1:] in GENERATED_ASSETS):
            name = path[1:]
            if "/" in name or name.startswith("."):
                return 404, {}, b"Unknown gate asset."
            mime = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2",
                    ".svg": "image/svg+xml", ".json": "application/json"}.get(Path(name).suffix, "text/plain")
            return 200, {"Content-Type": mime}, (ASSETS / name).read_bytes()
        if method == "GET" and (path == "/login" or path.startswith(("/enroll/", "/approve/"))):
            token = secrets.token_urlsafe(32)
            return 200, {"Content-Type": "text/html; charset=utf-8", "Set-Cookie": cookie(CSRF_COOKIE, token)}, self.page()
        if method == "GET" and path == "/api/context":
            return 200, {}, json.dumps({"csrf": read_cookie(headers, CSRF_COOKIE), "hosts": list(self.hosts), "appearance": self.appearance()}).encode()
        if method == "POST" and path.startswith("/api/"):
            check_csrf(headers, host)
            ip = headers.get("X-Real-IP", "unknown")
            operation = path.removeprefix("/api/")
            if operation not in {"login.start", "login.complete", "enroll.options", "enroll.complete",
                                  "approval.options", "approval.complete"}:
                return 404, {}, b"Unknown gate operation. Reload the page."
            params = json.loads(body)
            if not isinstance(params, dict):
                raise ValueError("Send a JSON object.")
            if "host" in params and params["host"] not in self.hosts:
                raise ValueError("Unknown UI host. Choose an installed plugin.")
            self.limits.attempt(ip, "approval" if operation.startswith("approval.") else "login")
            if operation in ("login.start", "login.complete", "approval.complete"):
                from gate.security import address_key
                params["address"] = address_key(ip)
            result = self._apid(operation, params)
            return 200, {}, json.dumps(result).encode()
        return 404, {}, b"No gate page here. Open your dashboard to sign in."


class Deadlines:
    """One reaper thread for every request deadline, not a Timer per request."""

    def __init__(self):
        self._changed = threading.Condition()
        self._due = {}
        self._thread = None

    def arm(self, seconds, action):
        token = object()
        with self._changed:
            self._due[token] = (time.monotonic() + seconds, action)
            if self._thread is None:
                reaper = threading.Thread(target=self._run, name="gate-deadlines", daemon=True)
                try:
                    reaper.start()
                except BaseException:
                    del self._due[token]
                    raise
                self._thread = reaper
            self._changed.notify()
        return token

    def cancel(self, token):
        with self._changed:
            self._due.pop(token, None)

    def _run(self):
        while True:
            with self._changed:
                now = time.monotonic()
                expired = [token for token, (due, _) in self._due.items() if due <= now]
                actions = [self._due.pop(token)[1] for token in expired]
                if not actions:
                    soonest = min((due for due, _ in self._due.values()), default=None)
                    self._changed.wait(None if soonest is None else soonest - now)
                    continue
            for action in actions:
                try:
                    action()
                except Exception:  # one broken deadline must not disarm the rest
                    logging.getLogger(__name__).exception("Gate deadline action failed.")


DEADLINES = Deadlines()


def access_log(status, headers, method, path):
    # Caddy access-log shape for CrowdSec. Query strings hold login codes;
    # never log them, cookies, assertions, proofs or forwarded secrets.
    request = {"remote_ip": headers.get("X-Real-IP", "unknown")[:64], "method": method[:16],
               "host": headers.get("Host", "")[:256], "uri": urlsplit(path).path[:2048]}
    def encode():
        return (json.dumps({"logger": "http.log.access.gate", "ts": time.time(), "status": status,
                            "request": request}) + "\n").encode()
    line = encode()
    # JSON escaping can grow a field up to sixfold. Shorten the longest
    # fields until the record fits, so every request is still logged.
    while len(line) > ACCESS_LOG_MAX:
        key = max(("uri", "host"), key=lambda name: len(request[name]))
        request[key] = request[key][:len(request[key]) // 2]
        line = encode()
    if os.write(ACCESS_LOG_FD, line) != len(line):
        raise OSError("Gate access record was written partially.")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # The kernel queue that holds a burst while the accept loop waits. The
    # stdlib default of 5 drops (Linux: delays a second; BSD: resets) most
    # of a 16-asset page load arriving at once.
    request_queue_size = 128

    def __init__(self, address, gate, *, forward_only=False):
        self.gate, self.forward_only = gate, forward_only
        self.slots = threading.BoundedSemaphore(FORWARD_CONNECTIONS if forward_only else MAIN_CONNECTIONS)
        self.body_slots = threading.BoundedSemaphore(4)
        super().__init__(address, Handler)

    def server_bind(self):
        # HTTPServer resolves its own hostname during bind. Gate needs no
        # DNS access and must also start on a network with no DNS route.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = "boxmunge-gate", self.server_address[1]

    def process_request(self, request, address):
        if not self.slots.acquire(timeout=ACCEPT_WAIT):
            request.close()
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    timeout = 5
    server_version = "boxmunge-gate"
    sys_version = ""

    def handle_one_request(self):
        watchdog = DEADLINES.arm(15, self._expire)
        try:
            super().handle_one_request()
        finally:
            DEADLINES.cancel(watchdog)

    def _expire(self):
        try:
            self.connection.shutdown(socket.SHUT_RD)
        except OSError:
            pass

    def do_GET(self):
        self._serve()

    do_POST = do_GET

    def _serve(self):
        self.close_connection = True
        try:
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Host", [])) != 1:
                raise ValueError("Use one Host header and a fixed request size.")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) > 1 or (lengths and (not lengths[0].isascii() or not lengths[0].isdigit())):
                raise ValueError("Use one decimal Content-Length header.")
            length = int(lengths[0]) if lengths else 0
            if self.server.forward_only and (self.command != "GET" or urlsplit(self.path).path != "/forward-auth"):
                raise ValueError("This listener serves forward-auth only.")
            if length > 16384 or (self.command == "GET" and length):
                raise ValueError("Gate request is too large or has an unexpected body. Reload the page.")
            if length:
                if not self.server.body_slots.acquire(blocking=False):
                    self.send_error(503, "Gate body capacity is busy; retry shortly.")
                    return
                timer = DEADLINES.arm(2, self._expire)
                try:
                    raw = self.rfile.read(length)
                finally:
                    DEADLINES.cancel(timer)
                    self.server.body_slots.release()
            else:
                raw = b""
            if len(raw) != length:
                raise ValueError("Gate request was incomplete. Reload the page.")
            status, headers, payload = self.server.gate.handle(self.command, self.path, self.headers, raw)
        except UpstreamBusy as exc:
            status, headers, payload = 503, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode()
        except GateContractError as exc:
            status, headers, payload = 500, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode()
        except (ValueError, TypeError, KeyError) as exc:
            status, headers, payload = 400, {"Content-Type": "application/json"}, json.dumps({"error": str(exc)}).encode()
        except OSError:
            status, headers, payload = 503, {"Content-Type": "application/json"}, b'{"error":"The gate cannot reach apid. Inspect its systemd service over SSH."}'
        self.send_response(status)
        mime = "text/plain; charset=utf-8" if status >= 400 else "application/json"
        for key, value in {"Content-Type": mime, "Cache-Control": "no-store",
                           "Content-Security-Policy": CSP, "Referrer-Policy": "no-referrer",
                           "X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin", **headers}.items():
            for entry in value if isinstance(value, list) else [value]:
                self.send_header(key, entry)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        access_log(status, self.headers, self.command, self.path)

    def log_message(self, *_):
        pass  # access log above deliberately excludes query strings
