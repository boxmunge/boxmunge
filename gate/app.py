# SPDX-License-Identifier: Apache-2.0
"""Static passkey pages and a narrow apid relay. No plugin assets are served."""
from __future__ import annotations

import hmac
import html
import hashlib
import json
import logging
import secrets
import socket
import threading
import time
from concurrent.futures import Future
from socketserver import TCPServer
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from gate.client import AppearanceUnreadable
from gate.security import (CSRF_COOKIE, CSP, SESSION_COOKIE, LOGIN_COOKIE, Limits, check_csrf,
                           cookie, proof, read_cookie)

ASSETS = Path(__file__).parent / "static"
GENERATED_ASSETS = frozenset(json.loads((ASSETS / "assets.json").read_text()))
APPEARANCE_TTL = 5.0
APPEARANCE_WAIT_TIMEOUT = 1.0
DEFAULT_APPEARANCE = {"theme": "graphite", "mode": "dark"}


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


class UpstreamBusy(ValueError):
    """One class of gate traffic has filled its apid allowance."""


class GateContractError(RuntimeError):
    """A server-owned response or template is broken, not the browser request."""


class Gate:
    def __init__(self, config, apid, proof_key, proxy_token):
        self.auth_host, self.hosts = config["auth_host"], config["hosts"]
        self.apid, self.proof_key, self.proxy_token = apid, proof_key, proxy_token
        self.limits = Limits()
        # Both listeners share the 16-slot apid-gate socket. Bound each class
        # before opening a connection, preserving capacity in both directions.
        self.auth_slots = threading.BoundedSemaphore(8)
        self.ceremony_slots = threading.BoundedSemaphore(8)
        self._appearance_lock = threading.Lock()
        self._appearance_value, self._appearance_until = None, 0.0
        self._appearance_pending = None
        self._appearance_stalled = False

    def _apid(self, operation, params):
        slots = self.auth_slots if operation == "session.check" else self.ceremony_slots
        if not slots.acquire(blocking=False):
            raise UpstreamBusy("Gate request capacity is busy. Retry shortly.")
        try:
            return self.apid(operation, params)
        finally:
            slots.release()

    def appearance(self):
        try:
            return self._cached_appearance()
        except AppearanceUnreadable:
            return dict(DEFAULT_APPEARANCE)

    def _cached_appearance(self):
        # Anonymous loads share at most one ceremony allocation, leaving the
        # other seven available and preserving the shared 16-connection bound.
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
        except BaseException as exc:
            with self._appearance_lock:
                self._appearance_pending = None
            pending.set_exception(exc)
            raise
        else:
            with self._appearance_lock:
                self._appearance_value = value
                self._appearance_until = time.monotonic() + APPEARANCE_TTL
                self._appearance_pending = None
            pending.set_result(value)
            return dict(value)

    def page(self):
        value = self.appearance()
        page = (ASSETS / "index.html").read_text()
        marker = 'data-theme="graphite" data-mode="dark"'
        if page.count(marker) != 1:
            raise GateContractError("Gate page needs exactly one appearance marker. Restore gate/static/index.html from this release.")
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

    def handle(self, method, target, headers, body):
        host = headers.get("Host", "")
        if (not hmac.compare_digest(headers.get("X-Gate-Proxy", ""), self.proxy_token)
                or host not in (self.auth_host, *self.hosts)):
            return 403, {}, b"Gate proxy or host is not trusted. Inspect the Caddy gate configuration."
        path, query = urlsplit(target).path, parse_qs(urlsplit(target).query, max_num_fields=8)
        if method == "GET" and path == "/forward-auth":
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
            if len(session) != 43:
                return self.signed_out(host, headers)
            try:
                result = self._apid("session.check", {"host": host, "session": session})
                if result["plugin"] != self.hosts.get(host):
                    raise ValueError("Plugin host changed. Sign in again.")
            except OSError:
                return 503, {}, b"The gate cannot reach apid. Inspect systemctl status boxmunge-apid-gate.service over SSH."
            except UpstreamBusy:
                raise
            except ValueError:
                return self.signed_out(host, headers)
            return 200, {"X-Boxmunge-Session-Proof": proof(self.proof_key, session, result["plugin"])}, b""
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
            return 404, {}, b"No gate page here. Open the login page."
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
        return 404, {}, b"No gate page here. Open /login."


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, gate, *, forward_only=False):
        self.gate, self.slots = gate, threading.BoundedSemaphore(16)
        self.body_slots = threading.BoundedSemaphore(4)
        self.forward_only = forward_only
        super().__init__(address, Handler)

    def server_bind(self):
        # HTTPServer resolves its own hostname during bind. Gate needs no
        # DNS access and must also start on a network with no DNS route.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = "boxmunge-gate", self.server_address[1]

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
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
        watchdog = threading.Timer(15, self._expire)
        watchdog.daemon = True
        watchdog.start()
        try:
            super().handle_one_request()
        finally:
            watchdog.cancel()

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
                timer = threading.Timer(2, self._expire)
                timer.daemon = True
                timer.start()
                try:
                    raw = self.rfile.read(length)
                finally:
                    timer.cancel()
                    self.server.body_slots.release()
            else:
                raw = b""
            if len(raw) != length:
                raise ValueError("Gate request was incomplete. Reload the page.")
            status, headers, payload = self.server.gate.handle(self.command, self.path, self.headers, raw)
        except UpstreamBusy as exc:
            status, headers, payload = 503, {}, json.dumps({"error": str(exc)}).encode()
        except GateContractError as exc:
            status, headers, payload = 500, {}, json.dumps({"error": str(exc)}).encode()
        except (ValueError, TypeError, KeyError) as exc:
            status, headers, payload = 400, {}, json.dumps({"error": str(exc)}).encode()
        except OSError:
            status, headers, payload = 503, {}, b'{"error":"The gate cannot reach apid. Inspect its systemd service over SSH."}'
        self.send_response(status)
        for key, value in {"Content-Type": "application/json", "Cache-Control": "no-store",
                           "Content-Security-Policy": CSP, "Referrer-Policy": "no-referrer",
                           "X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin", **headers}.items():
            for entry in value if isinstance(value, list) else [value]:
                self.send_header(key, entry)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        # Caddy access-log shape for CrowdSec. Query strings hold login codes;
        # never log them, cookies, assertions, proofs or forwarded secrets.
        print(json.dumps({"logger": "http.log.access.gate", "ts": time.time(), "status": status,
            "request": {"remote_ip": self.headers.get("X-Real-IP", "unknown"),
                        "method": self.command, "host": self.headers.get("Host", ""),
                        "uri": urlsplit(self.path).path}}), flush=True)

    def log_message(self, *_):
        pass  # access log above deliberately excludes query strings
