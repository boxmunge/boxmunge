# SPDX-License-Identifier: Apache-2.0
"""Fixed browser routes shared by installed plugins and the local preview.

Run from the repository root. This is a development tool, not a production
web server or a replacement for the passkey gate. Only explicit observe
routes are forwarded; no browser-selected action name reaches apid.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import select
import socket
import stat
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode, parse_qs, urlsplit
if __package__:
    from plugins.server_assets import ASSETS
    from plugins.wall_cache import Cache
    from plugins.wall_guard import ScreenRoutes, screen_request
    from plugins.http_refusal import drain_request
    from plugins.routes import (POST_ROUTES, SECURITY_VIEWS, SESSION_READS, SLOW_CONTROLS, post_route, query, parse, route_api,
                                security_view_route)
    from plugins.layout_store import layout_route
    from plugins.theme_relay import theme_route
else:
    from server_assets import ASSETS
    from wall_cache import Cache
    from wall_guard import ScreenRoutes, screen_request
    from http_refusal import drain_request
    from routes import (POST_ROUTES, SECURITY_VIEWS, SESSION_READS, SLOW_CONTROLS, post_route, query, parse, route_api,
                        security_view_route)
    from layout_store import layout_route
    from theme_relay import theme_route

MAX_RESPONSE = 8 * 1024 * 1024
STREAM_IDLE_TIMEOUT = 310
PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
JOB = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")
# The host service admits HOST_REQUESTS ordinary requests per plugin at once
# (app_worker.PEER_CONNECTIONS); an event stream uses one until it is
# authorized. Lanes sum to HOST_REQUESTS: owner reads and stream opens share
# READ_LANE, controls have CONTROL_LANE, and screens have their own WALL_LANE
# and backlog, so they never queue behind owner reads.
# Slow controls (SLOW_CONTROLS: a storage probe of up to ~10 s, a test alert,
# saving alert keys, which sends one)
# run one at a time on a read slot, never on the control lane: an approval
# never waits behind one. Status, health and jobs reads answer from apid's
# live state in milliseconds, so the other read slot keeps up meanwhile.
# Session startup is a quick read and uses the read lane too.
HOST_REQUESTS = 4
READ_LANE = 2
WALL_LANE = 1
CONTROL_LANE = HOST_REQUESTS - READ_LANE - WALL_LANE  # 1: approvals and actions are rare, one at a time
WALL_BACKLOG = 12  # distinct screen reads running or waiting: a normal layout from a few screens queues
WALL_FOLLOWERS = 24  # identical reads that share one in-flight read
APP_BACKLOG = 2  # app reads running or waiting; they never count against READ_BACKLOG
APP_READS = 1  # app admin reads (catalog, data) are slow: only this many hold a read lane, so fast reads never wait on them
READ_BACKLOG = 6  # reads running or waiting for the read lane
MAX_STREAMS = 4  # apid's per-plugin event stream limit (sse.MAX_STREAMS)
LANE_WAIT = 15.0
# Browser connections: queued reads and open streams cannot take the last six.
ACCEPT_SLOTS = READ_BACKLOG + APP_BACKLOG + WALL_BACKLOG + WALL_FOLLOWERS + MAX_STREAMS + 6
ACCEPT_WAIT = 2.0


class UpstreamError(Exception):
    """The API daemon did not return a bounded JSON response."""


class Busy(Exception):
    """The adapter's own budget is full; nothing was sent to apid."""


class Budget:
    """Upstream capacity per adapter: reads wait for their lane and can never
    hold the capacity reserved for controls."""

    def __init__(self) -> None:
        self.lanes = {"read": threading.BoundedSemaphore(READ_LANE),
                      "control": threading.BoundedSemaphore(CONTROL_LANE),
                      "wall": threading.BoundedSemaphore(WALL_LANE)}
        self.backlog = threading.BoundedSemaphore(READ_BACKLOG)
        self.app_reads = threading.BoundedSemaphore(APP_READS)
        self.app_backlog = threading.BoundedSemaphore(APP_BACKLOG)
        self.wall_backlog = threading.BoundedSemaphore(WALL_BACKLOG)
        self.wall_cache, self.theme_cache = Cache(followers=WALL_FOLLOWERS), Cache(ttl=60, limit=16)
        self.theme_compiled = Cache(ttl=60, limit=16)
        self.streams = threading.BoundedSemaphore(MAX_STREAMS)
        self.probe = threading.BoundedSemaphore(1)

    @contextmanager
    def lane(self, name: str):
        """"app" is a slow app admin read: it has its own small backlog, waits for the
        single app-read slot, and then takes a read lane, so it can never keep every
        read lane or every read backlog token from the fast reads."""
        if name == "probe":
            if not self.probe.acquire(blocking=False):
                raise Busy("A storage or alert check is already running; try again when it finishes.")
            try:
                with self.lane("slow-read"):
                    yield
            finally:
                self.probe.release()
            return
        # "slow-read" is a probe: like an app read it holds the single slow slot, so at most
        # one slow request occupies a read lane at once.
        kind = "read" if name in ("app", "slow-read") else name
        backlog = {"read": self.backlog, "slow-read": self.backlog, "app": self.app_backlog, "wall": self.wall_backlog}.get(name)
        if backlog is not None and not backlog.acquire(blocking=False):
            limit = {"read": READ_BACKLOG, "slow-read": READ_BACKLOG, "app": APP_BACKLOG, "wall": WALL_BACKLOG}[name]
            subject = "Status screens" if name == "wall" else "The dashboard"
            advice = "It will try again shortly." if name == "wall" else "Close extra dashboard tabs if this persists."
            raise Busy(f"{subject} already has {limit} {'app ' if name == 'app' else ''}reads waiting for apid; "
                       f"it reads again on its next update. {advice}")
        deadline = time.monotonic() + LANE_WAIT  # one wait budget for every semaphore below
        busy = UpstreamError(f"apid stayed busy for {LANE_WAIT:g}s with this dashboard's earlier "
                             "requests. Retry; inspect slow app admin endpoints if this persists.")
        def take(semaphore):
            if not semaphore.acquire(timeout=max(0.0, deadline - time.monotonic())):
                raise busy
        try:
            held_app = name in ("app", "slow-read")
            if held_app:
                take(self.app_reads)
            try:
                take(self.lanes[kind])
                try:
                    yield
                finally:
                    self.lanes[kind].release()
            finally:
                if held_app:
                    self.app_reads.release()
        finally:
            if backlog is not None:
                backlog.release()

    @contextmanager
    def stream(self):
        if not self.streams.acquire(blocking=False):
            raise Busy(f"{MAX_STREAMS} event streams are already open through this dashboard; "
                       "close another dashboard tab and reload.")
        try:
            yield
        finally:
            self.streams.release()


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("localhost", timeout=20)
        self.path = str(path)
        self.stream_transport: socket.socket | None = None

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def api_remedy(production=False):
    if production:
        return ("Over SSH, inspect plugin list, the plugin's API systemd socket and logs; "
                "run plugin heal after correcting its registration or mount.")
    return "Start boxmunge-apid --dev with this --socket and retry."


def stream_refusal(response):
    """Retain only a bounded, printable API error message, never an HTML body."""
    raw = response.read(2049)
    message = ""
    if len(raw) <= 2048:
        try:
            document = json.loads(raw)
            error = document.get("error") if isinstance(document, dict) else None
            reason = error.get("message") if isinstance(error, dict) else None
            if isinstance(reason, str):
                message = " " + "".join(c if c.isprintable() else " " for c in reason[:512])
        except (ValueError, UnicodeError, RecursionError):
            pass
    return f"apid refused the event stream (HTTP {response.status}).{message}"


def request_api(path: Path, method: str, target: str, params: dict | None = None, **kwargs) -> dict:
    return relay_api(path, method, target, params, **kwargs)[1]


def relay_api(path: Path, method: str, target: str, params: dict | None = None, *, document=None, proof=None, production=False) -> tuple[int, dict]:
    """One apid call: its HTTP status and envelope, relayed to the browser unchanged."""
    connection = UnixConnection(path)
    try:
        value = document if document is not None else {"params": params} if params is not None else None
        if proof and value is not None and (target in {"/v1/approvals", "/v1/session"} or target.startswith("/v1/actions/")):
            value = {**value, "session_proof": proof}
        body = json.dumps(value) if value is not None else None
        connection.request(method, target, body=body,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise UpstreamError("apid response exceeds 8 MiB; narrow the requested data. " + api_remedy(production))
        if response.getheader("Content-Type", "").split(";", 1)[0] != "application/json":
            raise UpstreamError("apid returned a non-JSON response. " + api_remedy(production))
        document = json.loads(data)
        if not isinstance(document, dict) or not isinstance(document.get("ok"), bool):
            raise UpstreamError("apid returned an invalid envelope. " + api_remedy(production))
        if document["ok"] != (200 <= response.status < 300):
            raise UpstreamError(f"apid returned HTTP {response.status} with ok={document['ok']}. " + api_remedy(production))
        return response.status, document
    except (OSError, http.client.HTTPException, ValueError) as exc:
        description = "Cannot reach the plugin API" if production else "Cannot read the fixture API"
        raise UpstreamError(f"{description} ({type(exc).__name__}). " + api_remedy(production)) from exc
    finally:
        connection.close()


def browser_app_frame(name, data):
    """A fixed browser listener for provider-named, already grant-filtered events."""
    if not re.fullmatch(r"app\.[a-z0-9][a-z0-9-]{0,62}\.[a-z][a-z0-9_]{0,62}", name):
        return b""
    value = json.loads(b"\n".join(data))
    if not isinstance(value, dict) or value.get("ok") is not True:
        return b""
    if "data" not in value:
        raise ValueError(f"App event frame {name!r} is missing data.")
    payload = {"project": name.split(".")[1], "stream_event": name, "payload": value["data"]}
    return b"event: app\ndata: " + json.dumps({"ok": True, "data": payload}).encode() + b"\n\n"


class DevServer(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, port: int, assets: Path, api_socket: Path, *, controls=False, dev_gate_origin=None) -> None:
        self.assets, self.api_socket = assets, api_socket
        self.fixture_controls, self.production = controls, False
        self.dev_gate_origin = dev_gate_origin
        self.slots = threading.BoundedSemaphore(ACCEPT_SLOTS)
        self.budget = Budget()
        self.streams: set[UnixConnection] = set()
        self.stream_lock = threading.Lock()
        self.closing = threading.Event()
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    def process_request(self, request, address):
        if not self.slots.acquire(timeout=ACCEPT_WAIT):
            try:
                drain_request(request)
                request.settimeout(.1)
                request.sendall(b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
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

    def server_close(self):
        self.closing.set()
        with self.stream_lock:
            for connection in self.streams:
                transport = connection.stream_transport or connection.sock
                if transport:
                    try:
                        transport.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        super().server_close()


class Handler(ScreenRoutes, BaseHTTPRequestHandler):
    wall_errors = (Busy, UpstreamError)
    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(5)

    def _wall_request(self, method):
        if (not screen_request(getattr(self, "headers", {}))
                and (self.path.startswith(("/wall/", "/api/wall/")) or self.path == "/favicon.ico")):
            if method not in ("GET", "HEAD"):
                self.close_connection = True
            self._screen_response((403, [], b"Open status screens in a paired browser."))
            return True
        return super()._wall_request(method)

    def _allowed(self, *, document_navigation=False) -> bool:
        # Require the configured host and origin even for document navigations.
        return (self.headers.get_all("Host") == [self.server.host]
                and self.headers.get("Origin", self.server.origin) == self.server.origin
                and (document_navigation or self.headers.get("Sec-Fetch-Site", "same-origin") in
                     ("same-origin", "none")))

    def _send(self, status: int, body: bytes, content_type: str, *, headers=None) -> None:
        if (getattr(self.server, "fixture_controls", False) and content_type.startswith("text/html")
                and not screen_request(getattr(self, "headers", {}))):
            banner = b'<aside id="test-mode-banner" class="bm-banner" role="status" data-protected><span class="bm-banner__title">TEST MODE</span><span class="bm-banner__line">Test operator \xc2\xb7 Local app actions may change dev data</span></aside>'
            root = re.search(br'<div\b[^>]*\bid="dashboard"[^>]*>', body)
            body = (body[:root.end()] + banner + body[root.end():] if root else
                    body.replace(b"<body>", b"<body>" + banner, 1))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", (headers or {}).get("Cache-Control", "no-store"))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in (headers or {}).items():
            if name != "Cache-Control":
                self.send_header(name, value)
        # A screen page may fetch only the screen API and keeps no opener relation with an owner
        # window, so a browser also signed in as the owner never acts as the owner from it.
        screen = screen_request(getattr(self, "headers", {}))
        if screen or self.path.startswith("/fixture-approve/"):
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        connect = self.server.origin + "/api/wall/" if screen else "'self'"
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; "
                         f"style-src 'self'; connect-src {connect}; img-src 'self'; font-src 'self'; "
                         "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'")
        self.end_headers()
        if getattr(self, "command", "GET") != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, document: dict) -> None:
        self._send(status, json.dumps(document).encode(), "application/json")

    def _asset(self, filename, content_type):
        parts = filename.split("/")
        if any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", part) or part in (".", "..") for part in parts):
            raise ValueError("Invalid static asset name.")
        directory = os.open(self.server.assets, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                os.close(directory)
                directory = child
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            with os.fdopen(fd, "rb") as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_RESPONSE:
                    raise ValueError("Static assets must be bounded plain files with one link.")
                body = stream.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise ValueError("Static asset exceeds the response limit.")
        finally:
            os.close(directory)
        self._send(200, body, content_type)

    def _client_gone(self):
        """True once the browser closed this connection; nothing is waiting for the answer."""
        connection = getattr(self, "connection", None)
        if connection is None:
            return False  # no socket to inspect (a handler built without one)
        try:
            if not select.select([connection], [], [], 0)[0]:
                return False  # nothing to read: still open, waiting for our answer
            return connection.recv(1, socket.MSG_PEEK) == b""
        except OSError:
            return True

    def _drop_if_gone(self, droppable):
        if droppable and self._client_gone():
            # Free the lane and backlog slot for the next load instead of reading for nobody.
            raise Busy("The browser closed this request before it reached apid.")

    def _request_api(self, method, target, params=None, *, lane, **kwargs):
        # Reads are idempotent, so a closed browser connection makes them safe to drop:
        # GET reads and the POST /v1/actions/<read> relays of the read and app lanes.
        droppable = lane in ("read", "app") and (method == "GET" or target.startswith("/v1/actions/"))
        self._drop_if_gone(droppable)  # before queueing
        with self.server.budget.lane(lane):
            self._drop_if_gone(droppable)  # after the lane wait
            result = relay_api(self.server.api_socket, method, target, params,
                               production=getattr(self.server, "production", False), **kwargs)
            status, document = result
            error = document.get("error")
            path = urlsplit(target).path
            if (lane in ("read", "app") and method == "GET" and status == 503
                    and path != "/v1/approvals" and not path.startswith(("/v1/approvals/", "/v1/actions/"))
                    and isinstance(error, dict) and error.get("code") == "unavailable"):
                time.sleep(0.05)
                self._drop_if_gone(droppable)  # before the retry
                result = relay_api(self.server.api_socket, method, target, params,
                                   production=getattr(self.server, "production", False), **kwargs)
            return result

    def _relay(self, method, target, params=None, *, lane, **kwargs):
        self._json(*self._request_api(method, target, params, lane=lane, **kwargs))

    def _owner_GET(self) -> None:
        shell = (self.path == "/" or getattr(self.server, "fixture_controls", False)
                 and self.path.startswith("/fixture-approve/"))
        document_navigation = (shell and self.headers.get("Sec-Fetch-Mode") == "navigate"
                               and self.headers.get("Sec-Fetch-Dest") == "document")
        if not self._allowed(document_navigation=document_navigation):
            self._json(403, {"ok": False, "error": {"message":
                f"Open {self.server.origin} directly; cross-origin fixture access is refused."}})
            return
        try:
            parsed = urlsplit(self.path)
            if self._local_session("GET"):
                return
            if not getattr(self.server, "production", False):
                if __package__:
                    from plugins.dev_preview import preview_route
                else:
                    from dev_preview import preview_route
                if preview_route(self):
                    return
            if theme_route(self, UnixConnection, UpstreamError):
                return
            if layout_route(self, "GET"):
                return
            if parsed.path == "/api/appearance":
                if parsed.query:
                    raise ValueError("Appearance takes no query fields.")
                self._relay("GET", "/v1/appearance", lane="read")
                return
            if parsed.path in ("/api/live", "/api/job-stream"):
                with self.server.budget.stream():
                    self._stream(parsed)
                return
            fixture = getattr(self.server, "fixture_controls", False)
            if fixture and parsed.path.startswith("/fixture-approve/"):
                query("/?approval_id=" + parsed.path.removeprefix("/fixture-approve/"), ("approval_id",))
                self._send(200, (self.server.assets / "fixture-approve.html").read_bytes(), "text/html; charset=utf-8")
                return
            if parsed.path == "/api/catalog":
                if parsed.query:
                    raise ValueError("The action catalog takes no query fields.")
                self._relay("GET", "/v1/actions", lane="read")
                return
            if parsed.path == "/api/approvals":
                if parsed.query:
                    raise ValueError("Approval catch-up takes no query fields.")
                self._relay("GET", "/v1/approvals", lane="read")
                return
            if parsed.path == "/api/session" and not parsed.query:
                self._relay("POST", "/v1/session", document={}, lane="read",
                            proof=self.headers.get("X-Boxmunge-Session-Proof"))
                return
            if parsed.path in SECURITY_VIEWS:
                method, target, document = security_view_route(self.path)
                proof = self._session_proof() if document is not None else None
                self._relay(method, target, lane="read",
                            document={**document, "session_proof": proof} if proof else document)
                return
            if parsed.path == "/api/ui":
                status, document = self._request_api("GET", "/v1/ui", lane="read")
                gate_origin = getattr(self.server, "dev_gate_origin", None)
                if fixture and gate_origin and document.get("ok") and document["data"].get("fixture") is True:
                    document["data"].update(auth_origin=gate_origin, test_gate=True)
                self._json(status, document)
                return
            if parsed.path in {"/api/app-catalog", "/api/app-data", "/api/fixture-plan"}:
                fields = ("project",) if parsed.path == "/api/app-catalog" else ("project", "name") if parsed.path == "/api/app-data" else ("approval_id",)
                params = query(self.path, fields, optional=("cursor", "arguments") if parsed.path == "/api/app-data" else ())
                if parsed.path == "/api/fixture-plan":
                    if not fixture:
                        raise ValueError("Fixture approvals are disabled.")
                    status, document = self._request_api("GET", "/v1/dev/approval/" + params["approval_id"], lane="read")
                else:
                    suffix = "/catalog" if len(fields) == 1 else "/data/" + params["name"]
                    optional = {key: params[key] for key in ("arguments", "cursor") if key in params}
                    if optional:
                        suffix += "?" + urlencode(optional)
                    status, document = self._request_api("GET", "/v1/apps/" + params["project"] + suffix, lane="app")
                self._json(status, document)
                return
            if self.path in ASSETS:
                if self.path.startswith("/fixture-") and not fixture:
                    raise ValueError("Fixture pages are disabled in installed plugins.")
                filename, content_type = ASSETS[self.path]
                self._asset(filename, content_type)
                return
            nested = re.fullmatch(r"/(panels/[a-z-]+\.js|icons/[a-z-]+\.svg|tex/[a-z-]+\.svg|fonts/[a-zA-Z0-9_.-]+\.woff2|layouts/[a-z0-9-]+\.json)", parsed.path)
            if nested and not parsed.query:
                extension = nested[1].rsplit(".", 1)[1]
                self._asset(nested[1], {"js": "text/javascript; charset=utf-8", "svg": "image/svg+xml", "woff2": "font/woff2", "json": "application/json"}[extension])
                return
            action, params = route_api(self.path)
            self._relay("POST", f"/v1/actions/{action}", params, lane="read",
                        proof=self._session_proof() if action in SESSION_READS else None)
        except ValueError as exc:
            self._json(400, {"ok": False, "error": {"message": str(exc)}})
        except Busy as exc:
            self._json(503, {"ok": False, "error": {"message": str(exc)}})
        except (UpstreamError, OSError) as exc:
            self._json(502, {"ok": False, "error": {"message": str(exc)}})

    def _stream(self, parsed) -> None:
        query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=2)
        if parsed.path == "/api/live":
            if query and query != {"metrics": ["1"]}:
                raise ValueError("Fleet streams take no query parameters except metrics=1.")
            target = "/v1/events?metrics=1" if query else "/v1/events"
        else:
            if set(query) != {"id"} or len(query["id"]) != 1 or not JOB.fullmatch(query["id"][0]):
                raise ValueError("Choose a job from Recent jobs to open its event stream.")
            target = f"/v1/jobs/{query['id'][0]}/events"
        last = self.headers.get_all("Last-Event-ID")
        pattern = r"0|[1-9][0-9]{0,15}" if parsed.path == "/api/job-stream" else r"app1\.[0-9a-f]{16}\.(?:0|[1-9][0-9]{0,15})|[0-9a-f]{64}"
        if last and (len(last) != 1 or not re.fullmatch(pattern, last[0])):
            raise ValueError("Invalid Last-Event-ID; reopen this event stream without that header.")
        connection = UnixConnection(self.server.api_socket)
        with self.server.stream_lock:
            self.server.streams.add(connection)
        started = False
        response = None
        production = getattr(self.server, "production", False)
        try:
            if self.server.closing.is_set():
                raise UpstreamError("API adapter is stopping; restart it before reconnecting.")
            # Until apid authorizes it, an opening stream holds one of the
            # plugin's ordinary host requests, so it waits in the read lane.
            with self.server.budget.lane("read"):
                connection.request("GET", target, headers={"Last-Event-ID": last[0]} if last else {})
                connection.sock.settimeout(15)
                # HTTPConnection drops its socket reference on a close-delimited
                # response. Keep a separate descriptor so shutdown can interrupt
                # the response read, even while its file object owns the socket.
                with self.server.stream_lock:
                    if self.server.closing.is_set():
                        raise UpstreamError("API adapter is stopping; restart it before reconnecting.")
                    connection.stream_transport = connection.sock.dup()
                reader_peer = connection.sock
                response = connection.getresponse()
            if response.status != 200 or response.getheader("Content-Type") != "text/event-stream":
                raise UpstreamError(stream_refusal(response) + " " + api_remedy(production))
            reader_peer.settimeout(STREAM_IDLE_TIMEOUT)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            started = True
            app_name, app_data = "", []
            while line := response.readline(MAX_RESPONSE + 1):
                if len(line) > MAX_RESPONSE:
                    raise UpstreamError("An event exceeded the adapter limit; narrow the requested log.")
                self.wfile.write(line)
                if parsed.path == "/api/live":
                    if line.startswith(b"event:"):
                        app_name = line[6:].strip().decode("ascii")
                    elif line.startswith(b"data:") and app_name.startswith("app."):
                        app_data.append(line[5:].strip())
                        if sum(map(len, app_data)) > MAX_RESPONSE:
                            raise UpstreamError("An app frame exceeded the adapter limit.")
                    elif line in (b"\n", b"\r\n"):
                        if app_data:
                            self.wfile.write(browser_app_frame(app_name, app_data))
                        app_name, app_data = "", []
                self.wfile.flush()
        except (OSError, http.client.HTTPException, UpstreamError, ValueError, RecursionError) as exc:
            if not started:
                if isinstance(exc, UpstreamError):
                    raise
                raise UpstreamError("Cannot open the event stream. " + api_remedy(production)) from None
            try:
                message = (f"Invalid app event frame: {exc}" if isinstance(exc, (ValueError, RecursionError))
                           else "API event stream disconnected. " + api_remedy(production))
                body = json.dumps({"ok": False, "error": {"message": message}})
                self.wfile.write(f"event: api_error\ndata: {body}\n\n".encode())
                self.wfile.flush()
            except OSError:
                pass  # browser already disconnected
        finally:
            with self.server.stream_lock:
                self.server.streams.discard(connection)
            if response is not None:
                response.close()
            if connection.stream_transport is not None:
                connection.stream_transport.close()
            connection.close()
            self.close_connection = True

    def _discard_body(self) -> None:
        """Read a refused request's bounded body first, so the client sees the
        refusal instead of a reset; anything unbounded closes the connection."""
        lengths = self.headers.get_all("Content-Length") or []
        if (self.headers.get("Transfer-Encoding") is None and len(lengths) == 1
                and re.fullmatch(r"[0-9]{1,5}", lengths[0]) and int(lengths[0]) <= 65536):
            self.rfile.read(int(lengths[0]))
        else:
            self.close_connection = True

    def _session_proof(self):
        """The gate's one-use session proof (Caddy strips any browser-sent copy), or None."""
        proofs = self.headers.get_all("X-Boxmunge-Session-Proof") or []
        if len(proofs) > 1 or proofs and not re.fullmatch(r"[A-Za-z0-9_.-]{1,4096}", proofs[0]):
            raise ValueError("Invalid login proof. Sign in again.")
        return proofs[0] if proofs else None

    def _local_session(self, method):
        if not getattr(self.server, "fixture_controls", False):
            return False
        if __package__:
            from plugins.local_session import local_session
        else:
            from local_session import local_session
        return local_session(self, method)

    def _owner_POST(self) -> None:
        if self._local_session("POST"):
            self.close_connection = True
            return
        if self._layout_mutation("POST"):
            return
        fixture = getattr(self.server, "fixture_controls", False)
        if self.path not in POST_ROUTES or not (fixture or getattr(self.server, "production", False)):
            self._discard_body()
            self._json(405, {"ok": False, "error": {"message": "Controls are disabled. Use the explicit fixture controls demo or install the plugin behind the gate."}})
            return
        if not self._allowed() or self.headers.get_all("Origin") != [self.server.origin]:
            self._discard_body()
            self._json(403, {"ok": False, "error": {"message": "Open this dashboard directly; cross-origin actions are refused."}})
            return
        try:
            lengths = self.headers.get_all("Content-Length")
            if (self.headers.get("Transfer-Encoding") is not None or not lengths or len(lengths) != 1
                    or not re.fullmatch(r"[0-9]{1,5}", lengths[0]) or int(lengths[0]) > 65536
                    or self.headers.get_all("Content-Type") != ["application/json"]):
                raise ValueError("Send one bounded JSON body with Content-Length.")
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError("Request body is incomplete.")
            target, document = post_route(self.path, parse(raw), fixture=fixture)
            status, response = self._request_api("POST", target, document=document, lane="probe" if self.path in SLOW_CONTROLS else "control",
                                                 proof=self._session_proof())
            if fixture and self.path == "/api/approval" and response.get("ok"):
                gate_origin = getattr(self.server, "dev_gate_origin", None)
                response["data"]["approve_url"] = (gate_origin + "/approve/" if gate_origin else "/fixture-approve/") + response["data"]["approval_id"]
            self._json(status, response)
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            self._json(400, {"ok": False, "error": {"message": str(exc)}})
        except Busy as exc:
            self._json(503, {"ok": False, "error": {"message": str(exc)}})
        except (UpstreamError, OSError) as exc:
            self._json(502, {"ok": False, "error": {"message": str(exc)}})

    def _layout_mutation(self, method):
        try:
            return layout_route(self, method)
        except Busy as exc:
            self._json(503, {"ok": False, "error": {"message": str(exc)}})
        except (UpstreamError, OSError) as exc:
            self._json(502, {"ok": False, "error": {"message": str(exc)}})
        return True

    def _owner_PUT(self) -> None:
        if not self._layout_mutation("PUT"):
            self._discard_body()
            self._json(405, {"ok": False, "error": {"message": "Unknown layout mutation route."}})

    def _owner_DELETE(self) -> None:
        if not self._layout_mutation("DELETE"):
            self._discard_body()
            self._json(405, {"ok": False, "error": {"message": "Unknown layout mutation route."}})

    def log_message(self, fmt: str, *args: object) -> None:
        # Do not echo browser-controlled targets or terminal control characters.
        print("fixture preview: request completed", file=sys.stderr)


def main() -> None:
    from boxmunge.api.dev.fixture import FixtureError, require_fixture
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controls", action="store_true", help="enable the explicit synthetic controls demo")
    parser.add_argument("--dev-gate-origin", help="with --controls: explicit loopback test gate origin")
    parser.add_argument("--plugin", choices=("dashboard-starter", "badge"), required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--port", type=int, default=47413)
    args = parser.parse_args()
    if not 47000 <= args.port <= 47999:
        parser.error("--port must be between 47000 and 47999 for this local preview")
    try:
        if args.dev_gate_origin:
            from gate.dev import origin
            if not args.controls:
                raise UpstreamError("--dev-gate-origin requires the explicit --controls fixture preview.")
            origin(args.dev_gate_origin)
        require_fixture(args.fixture_root)
        catalog = request_api(args.socket, "GET", "/v1/actions")
        if not catalog["ok"] or catalog.get("data", {}).get("mode") not in ("dev", "dev-controls"):
            raise UpstreamError("This preview requires boxmunge-apid --dev, never a real box.")
        if args.controls and catalog["data"]["mode"] != "dev-controls":
            raise UpstreamError("Start apid with --dev --dev-controls before enabling fixture buttons.")
        assets = Path(__file__).resolve().parent / args.plugin
        with DevServer(args.port, assets, args.socket, controls=args.controls, dev_gate_origin=args.dev_gate_origin) as server:
            print(f"FIXTURE ONLY — {server.origin} — Ctrl-C stops", file=sys.stderr)
            server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    except (FixtureError, UpstreamError, OSError, ValueError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
