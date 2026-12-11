# SPDX-License-Identifier: Apache-2.0
"""HTTP/1.1 with JSON bodies over a unix socket: how apid serves actions.

ApiApp turns a request into an Invoker call and an envelope; the request
handler only moves bytes. The principal is fixed when the server starts,
from the socket it listens on, and nothing a client sends can change it.

JSON responses carry api_version; indexed theme assets return checked bytes:
  {"api_version": "1.0", "ok": true, "action": "...", "data": {...}}
  {"api_version": "1.0", "ok": false, "error": {"code", "message", "details"?}}
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import socketserver
import stat
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from boxmunge.api import API_VERSION, sse
from boxmunge.api.invoke import Invoker
from boxmunge.api.peer_stopping import PeerStopping as PeerStopping
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.log import log_error

MAX_BODY_BYTES = 64 * 1024
# Seconds a connection may sit without sending: a client that stalls
# mid-body or idles on keep-alive is dropped rather than pinning a thread.
REQUEST_TIMEOUT = 30.0
# Connections served at once; one more is answered 503 and closed.
MAX_CONNECTIONS = 16
# Seconds a stopping server gives in-flight requests to finish.
DRAIN_TIMEOUT = 5.0
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,9}")
_BODY_KEYS = frozenset({"params", "approval", "session_proof"})
_ACTIONS_PREFIX = "/v1/actions/"
_JOBS_PREFIX = "/v1/jobs/"
# Request lines are client-chosen: C0 controls and DEL are logged as \xNN so
# no escape sequence reaches the developer's terminal.
_CONTROL_ESCAPES = {c: f"\\x{c:02x}" for c in (*range(0x20), 0x7f)}


class ServerError(Exception):
    """The server cannot start on the requested socket."""


_DUPLICATE_LENGTH = "Send exactly one Content-Length header."


class _BadFraming(Exception):
    """A request the HTTP layer refuses before any action is looked up."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class _HeaderReader:
    """Keep the stdlib header parser from treating EOF as a blank line."""

    def __init__(self, stream) -> None:
        self.stream = stream

    def readline(self, limit: int = -1) -> bytes:
        line = self.stream.readline(limit)
        if not line:
            raise _BadFraming(400, "The request headers need a blank-line terminator.")
        return line


class ApiApp:
    def __init__(self, invoker: Invoker, principal: Principal, *, mode: str) -> None:
        self._invoker = invoker
        self._principal = principal
        self._mode = mode

    def handle(self, method: str, target: str,
               body: bytes | None) -> tuple[int, Any]:
        """Return an HTTP status and a JSON envelope or indexed asset response."""
        path = "<unparsed target>"
        try:
            path = urlsplit(target).path
            return self._route(method, target if path.startswith(("/v1/apps/", "/v1/security/", "/v1/themes/")) or path == "/v1/session" else path, body)
        except ActionError as e:
            return e.http_status, error_body(e)
        except Exception as e:
            log_error("apid", f"internal error serving {method} {path}: {e}",
                      self._invoker.paths, detail={"traceback": traceback.format_exc()})
            error = ActionError(ErrorCode.FAILED,
                                "The request could not be completed. Inspect the operational log over SSH.")
            return error.http_status, error_body(error)

    def handle_connection(self, method, target, body, connection):
        return self.handle(method, target, body)

    def event_stream(self, target: str, last_ids: list[str] | None) -> sse.EventStream:
        from boxmunge.api.state_events import StateEvents
        watch = None
        if target == "/v1/events" and self._invoker._authorization is not None:
            watch = StateEvents(self._invoker.paths)
        app_events = None
        try:
            relay, auth = getattr(self._invoker, "_app_relay", None), self._invoker._authorization
            from boxmunge.api.principal import PrincipalKind
            if target == "/v1/events" and relay is not None and auth is not None and self._principal.kind is PrincipalKind.PLUGIN:
                def allowed():
                    from boxmunge.project_registry import load_registered_projects
                    grant = auth.grants.authorize(self._principal, {})
                    return {name for name in load_registered_projects(self._invoker.paths) if grant.allows(name)}
                app_events = relay.event_hub.subscribe(allowed, last_ids)
            return sse.EventStream(target, last_ids, self._event_read,
                approvals=self.approval_snapshot, approval_watch=watch, app_events=app_events)
        except BaseException:
            if watch is not None:
                watch.close()
            if app_events is not None:
                app_events.close()
            raise

    def _event_read(self, name, params):
        """Named scopes assemble project reads; they never run box-wide actions."""
        auth = self._invoker._authorization
        from boxmunge.api.principal import PrincipalKind
        if auth is not None and self._principal.kind is PrincipalKind.PLUGIN:
            grant = auth.grants.authorize(self._principal, params)
            if grant.all_tier is None and name in {"status.get", "health.get", "jobs.list"} and "project" not in params:
                from boxmunge.project_registry import load_registered_projects
                names = sorted(set(grant.project_tiers) & load_registered_projects(self._invoker.paths))
                if name == "health.get":
                    result = {"healthy": False, "exit_code": 1, "checks": [{"name": "scope", "status": "skip",
                        "detail": "Box-wide health needs all-project coverage. Read project.health for an allowed project."}]}
                elif name == "status.get":
                    result = {"projects": [row for project in names for row in self._invoker.invoke(
                        name, {"project": project}, self._principal).data["projects"]]}
                else:
                    jobs = [job for project in names for job in self._invoker.invoke(
                        name, {**params, "project": project}, self._principal).data["jobs"]]
                    result = {"jobs": sorted(jobs, key=lambda job: job["id"], reverse=True)[:params.get("limit", 12)]}
                if auth.grants.authorize(self._principal, params) != grant:
                    raise ActionError(ErrorCode.FORBIDDEN, "Plugin grant changed during the snapshot. Reconnect.")
                return result
        return self._invoker.invoke(name, params, self._principal).data

    def close(self):
        relay = getattr(self._invoker, "_app_relay", None)
        hub = getattr(relay, "_event_hub", None)
        if hub is not None:
            hub.close()

    def approval_snapshot(self):
        from boxmunge.api.principal import PrincipalKind
        if self._principal.kind is not PrincipalKind.PLUGIN:
            return {"approvals": []}
        auth = self._invoker._authorization
        if auth is None:
            return {"approvals": []}
        grant = auth.grants.authorize(self._principal, {})
        states = auth.ceremonies.states(self._principal,
            allows=lambda project: grant.tier_for(project) is Tier.OPERATE and (project is not None or grant.security_view))
        if auth.grants.authorize(self._principal, {}) != grant:
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin grant changed; reconnect to its API socket.")
        return {"approvals": states}

    def _route(self, method: str, path: str,
               body: bytes | None) -> tuple[int, Any]:
        from boxmunge.api.themes import route as theme_route
        themed = theme_route(self, method, path)
        if themed is not None:
            return themed
        from boxmunge.api.security_views import route
        security = route(self, method, path, body)
        if security is not None:
            return security
        if method == "GET" and path == "/v1/actions":
            return 200, ok_body({"principal": self._principal.id, "mode": self._mode,
                                 "actions": self._invoker.catalog(self._principal)})
        if method == "POST" and path.startswith(_ACTIONS_PREFIX):
            params, approval = parse_invoke_body(body)
            from boxmunge.api.admission import parse
            proof = parse(body.decode()).get("session_proof")
            result = self._invoker.invoke(path[len(_ACTIONS_PREFIX):], params,
                                          self._principal, approval, session_proof=proof)
            # 202: a job action was queued, and data is its job record.
            return 202 if result.job else 200, ok_body(result.data, action=result.action)
        if method == "GET" and path.startswith("/v1/apps/"):
            from urllib.parse import parse_qs, urlsplit
            target = urlsplit(path)
            parts = target.path.split("/")
            try:
                query = parse_qs(target.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2, errors="strict")
            except (ValueError, UnicodeError) as exc:
                raise ActionError(ErrorCode.INVALID_PARAMS, "Send cursor and arguments at most once as valid UTF-8.") from exc
            if set(query) - {"cursor", "arguments"} or any(len(values) != 1 for values in query.values()):
                raise ActionError(ErrorCode.INVALID_PARAMS, "Send cursor and arguments at most once.")
            if len(parts) == 5 and parts[4] == "catalog" and not query:
                result = self._invoker.invoke("app.catalog", {"project": parts[3]}, self._principal)
                return 200, ok_body(result.data, action=result.action)
            if len(parts) == 6 and parts[4] == "data":
                result = self._invoker.invoke("app.data", {"project": parts[3], "name": parts[5], **{k: v[0] for k, v in query.items()}}, self._principal)
                return 200, ok_body(result.data, action=result.action)
        if method == "GET" and path == "/v1/appearance":
            result = self._invoker.invoke("appearance.get", {}, self._principal)
            return 200, ok_body(result.data, action=result.action)
        if method == "GET" and path == "/v1/ui":
            auth = self._invoker._authorization
            if auth is None:
                raise ActionError(ErrorCode.UNAVAILABLE, "This API has no gate. Use the explicit fixture controls demo on a laptop.")
            return 200, ok_body({"auth_origin": "https://" + auth.ceremonies.rp_id, "mode": self._mode})
        if method == "GET" and (path == "/v1/approvals" or path.startswith("/v1/approvals/")):
            from boxmunge.api.principal import PrincipalKind
            if self._principal.kind is not PrincipalKind.PLUGIN:
                raise ActionError(ErrorCode.FORBIDDEN, "Only plugins read their own approval states.")
            if path == "/v1/approvals":
                return 200, ok_body(self.approval_snapshot())
            from boxmunge.api.jobs import JOB_ID_PATTERN
            identifier = path.removeprefix("/v1/approvals/")
            if not re.fullmatch(JOB_ID_PATTERN, identifier):
                raise ActionError(ErrorCode.APPROVAL_INVALID, "Use one valid approval id.")
            for state in self.approval_snapshot()["approvals"]:
                if state["approval_id"] == identifier:
                    return 200, ok_body(state)
            raise ActionError(ErrorCode.NOT_FOUND, "This approval is absent or no longer available to this plugin.")
        if method == "POST" and path == "/v1/approvals":
            from boxmunge.api.approval_requests import create
            return create(self, body)
        if method == "GET" and path.startswith(_JOBS_PREFIX) and path.count("/") == 3:
            result = self._invoker.invoke("job.get", {"id": path[len(_JOBS_PREFIX):]},
                                          self._principal)
            return 200, ok_body(result.data, action=result.action)
        raise ActionError(ErrorCode.NOT_FOUND,
                          f"No endpoint {method} {path}. docs/PLUGIN_API.md lists the "
                          f"endpoints.")


def ok_body(data: dict[str, Any], *, action: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"api_version": API_VERSION, "ok": True}
    if action is not None:
        body["action"] = action
    body["data"] = data
    return body


def error_body(error: ActionError) -> dict[str, Any]:
    return {"api_version": API_VERSION, "ok": False, "error": error.to_dict()}


def _reject_constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def parse_invoke_body(body: bytes | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(params, approval) from a POST /v1/actions/<name> body."""
    if not body:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          'The request body must be a JSON object: {"params": {...}}.')
    try:
        from boxmunge.api.admission import parse
        doc = parse(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          f"The request body is not valid JSON: {e}") from e
    except RecursionError as e:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          "The request body is nested too deeply.") from e
    if not isinstance(doc, dict):
        raise ActionError(ErrorCode.INVALID_PARAMS, "The request body must be a JSON object.")
    unknown = sorted(set(doc) - _BODY_KEYS)
    if unknown:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          f"Unexpected request field(s): {', '.join(unknown)}. "
                          f"Allowed: params, approval, session_proof.")
    if "params" not in doc:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          'The request body needs "params"; send {} for none.')
    if not isinstance(doc["params"], dict):
        raise ActionError(ErrorCode.INVALID_PARAMS, "params must be a JSON object.")
    approval = doc.get("approval")
    if "approval" in doc and not isinstance(approval, dict):
        raise ActionError(ErrorCode.INVALID_PARAMS, "approval must be a JSON object.")
    if "session_proof" in doc and (not isinstance(doc["session_proof"], str) or len(doc["session_proof"]) > 1024):
        raise ActionError(ErrorCode.INVALID_PARAMS, "session_proof must be a short proof string from the gate.")
    return doc["params"], approval


class _RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "boxmunge-apid"
    sys_version = ""
    timeout = REQUEST_TIMEOUT
    server: UnixHTTPServer

    def handle_one_request(self) -> None:
        """Serve one request, which must arrive whole (headers and body)
        within REQUEST_TIMEOUT. The per-read timeout alone would let a
        client trickling a byte at a time hold the thread indefinitely."""
        now = time.monotonic()
        start, count = getattr(self, "_request_budget", (now, 0))
        self._rate_limited = now - start < 1 and count >= 30
        self._request_budget = (start, count + 1) if now - start < 1 else (now, 1)
        self._watchdog = threading.Timer(REQUEST_TIMEOUT, self._expire)
        self._watchdog.daemon = True
        self._watchdog.start()
        try:
            super().handle_one_request()
        finally:
            self._watchdog.cancel()

    def _expire(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RD)  # pending reads see EOF
        except OSError:
            pass

    def parse_request(self) -> bool:
        stream = self.rfile
        self.rfile = _HeaderReader(stream)
        try:
            return super().parse_request()
        except _BadFraming as exc:
            self._refuse(exc.status, exc.message)
            return False
        finally:
            self.rfile = stream

    def _refuse(self, status: int, message: str) -> None:
        self.close_connection = True
        self._respond(status, {"api_version": API_VERSION, "ok": False, "error": {
            "code": ErrorCode.INVALID_PARAMS.value, "message": message}})

    def do_GET(self) -> None:
        self._watchdog.cancel()
        if self._rate_limited:
            self._refuse(429, "Too many requests on this connection; reconnect after a short delay.")
            return
        if self._duplicate_length():
            self._refuse(400, _DUPLICATE_LENGTH)
            return
        if self._declares_body():
            # Never leave a body unread on a kept-alive connection: it would
            # be parsed as the next request.
            self._refuse(400, "A GET takes no request body; send none.")
            return
        if sse.is_stream(self.path):
            self._events()
            return
        self._respond(*self.server.app.handle_connection("GET", self.path, None, self.connection))

    def _events(self) -> None:
        self.close_connection = True
        if not self.server.stream_slots.acquire(blocking=False):
            error = ActionError(ErrorCode.UNAVAILABLE,
                                f"{getattr(self.server.app, 'max_streams', sse.MAX_STREAMS)} event streams are already open; close an unused stream and retry.")
            self._respond(error.http_status, error_body(error))
            return
        stream = None
        try:
            try:
                if hasattr(self.server.app, "event_stream_connection"):
                    stream = self.server.app.event_stream_connection(self.path, self.headers.get_all("Last-Event-ID"), self.connection)
                else:
                    stream = self.server.app.event_stream(self.path, self.headers.get_all("Last-Event-ID"))
            except ActionError as exc:
                self._respond(exc.http_status, error_body(exc))
                return
            except Exception as exc:
                self._stream_error(f"Cannot open event stream: {type(exc).__name__}: {exc}")
                error = ActionError(ErrorCode.FAILED,
                                    "Cannot open event stream; inspect the operational log and reconnect.")
                self._respond(error.http_status, error_body(error))
                return
            if getattr(self.server.app, "separate_stream_capacity", False):
                self.server.release_stream_connection(self.connection)
            self.connection.settimeout(sse.WRITE_TIMEOUT)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for chunk in stream.frames(PeerStopping(self.server.stopping, self.connection)):
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except ActionError as exc:
                self.wfile.write(sse.frame("api_error", exc.to_dict()))
                self.wfile.flush()
            except OSError:
                raise
            except Exception as exc:
                self._stream_error(f"Event stream failed: {type(exc).__name__}: {exc}")
                self.wfile.write(sse.frame("api_error", {"code": "failed", "message":
                    "The event stream could not read box state. Inspect the operational log and reconnect."}))
                self.wfile.flush()
        except OSError:
            pass  # disconnected or slow receiver; no operation is in progress
        finally:
            try:
                if stream is not None and hasattr(stream, "close"):
                    stream.close()
            finally:
                self.server.stream_slots.release()

    def _duplicate_length(self) -> bool:
        return len(self.headers.get_all("Content-Length") or []) > 1

    def _declares_body(self) -> bool:
        return (self.headers.get("Transfer-Encoding") is not None
                or self.headers.get("Content-Length") not in (None, "0"))

    def _stream_error(self, message):
        if hasattr(self.server.app, "_invoker"):
            log_error("apid", message, self.server.app._invoker.paths)
        else:
            import logging
            logging.getLogger("boxmunge.apid").error(message)

    def do_POST(self) -> None:
        if self._rate_limited:
            self._watchdog.cancel()
            self._refuse(429, "Too many requests on this connection; reconnect after a short delay.")
            return
        try:
            body = self._read_body()
        except _BadFraming as e:
            self._refuse(e.status, e.message)
            return
        except ActionError as e:
            self.close_connection = True
            self._respond(e.http_status, error_body(e))
            return
        finally:
            self._watchdog.cancel()
        self._respond(*self.server.app.handle_connection("POST", self.path, body, self.connection))

    def _not_served(self) -> None:
        self._watchdog.cancel()
        if self._rate_limited:
            self._refuse(429, "Too many requests on this connection; reconnect after a short delay.")
            return
        self.close_connection = True  # any body is left unread
        self._respond(*self.server.app.handle_connection(self.command, self.path, None, self.connection))

    do_PUT = do_DELETE = do_PATCH = _not_served

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding") is not None:
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              "Chunked request bodies are not supported; send Content-Length.")
        if self._duplicate_length():
            raise _BadFraming(400, _DUPLICATE_LENGTH)
        raw = self.headers.get("Content-Length")
        if raw is None or not _CONTENT_LENGTH_RE.fullmatch(raw):
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              "A POST needs a Content-Length header giving the body size "
                              "in decimal digits.")
        length = int(raw)
        if length > getattr(self.server.app, "max_body_bytes", MAX_BODY_BYTES):
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              f"The request body is {length} bytes; the limit is "
                              f"{getattr(self.server.app, 'max_body_bytes', MAX_BODY_BYTES)}.")
        body = self.rfile.read(length)
        if len(body) < length:
            raise _BadFraming(408, f"The request did not arrive whole within "
                                   f"{REQUEST_TIMEOUT:g} seconds.")
        return body

    def _respond(self, status: int, body: Any) -> None:
        from boxmunge.api.themes import AssetResponse
        binary = isinstance(body, AssetResponse)
        payload = body.body if binary else (json.dumps(body) + "\n").encode()
        self.send_response(status)
        for key, value in (body.headers if binary else {"Content-Type": "application/json"}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def send_error(self, code: int, message: str | None = None,
                   explain: str | None = None) -> None:
        """Malformed HTTP gets a JSON envelope too, never an HTML page."""
        self.close_connection = True
        error = {"code": ErrorCode.INVALID_PARAMS.value,
                 "message": message or "Malformed HTTP request."}
        self._respond(code, {"api_version": API_VERSION, "ok": False, "error": error})

    def address_string(self) -> str:
        return "unix"  # a unix socket peer has no address

    def log_message(self, format: str, *args: Any) -> None:
        if self.server.access_log:
            sys.stderr.write(f"apid: {(format % args).translate(_CONTROL_ESCAPES)}\n")


class UnixHTTPServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, socket_path: Path, app: ApiApp, *, socket_mode: int,
                 access_log: bool = False, activated_fd: int | None = None) -> None:
        self.app = app
        self.stream_slots = threading.BoundedSemaphore(getattr(app, "max_streams", sse.MAX_STREAMS))
        self.stopping = threading.Event()
        self.access_log = access_log
        self._socket_mode = socket_mode
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._max_connections = MAX_CONNECTIONS
        self._live: set[Any] = set()  # connections with a request thread running
        self._live_changed = threading.Condition()
        self._stream_connections = set()
        self._connection_releases = {}
        super().__init__(str(socket_path), _RequestHandler, bind_and_activate=activated_fd is None)
        if activated_fd is not None:
            self.socket.close()
            self.socket = socket.socket(fileno=os.dup(activated_fd))
            if (self.socket.family != socket.AF_UNIX or self.socket.type != socket.SOCK_STREAM
                    or not self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
                self.socket.close()
                raise ServerError("Systemd must pass exactly one listening Unix stream socket.")
            self.server_address = self.socket.getsockname()

    def process_request(self, request: Any, client_address: Any) -> None:
        busy = None
        try:
            if hasattr(self.app, "acquire_connection"):
                release = self.app.acquire_connection(request)
                # Apps raise an ActionError to identify a more specific cap.
                busy = ActionError(ErrorCode.UNAVAILABLE,
                    "This caller already has every connection apid admits for it at once; "
                    "wait for one of its requests to finish, then retry.")
            else:
                release = self._slots.release if self._slots.acquire(blocking=False) else None
        except ActionError as exc:
            self._refuse_busy(request, exc)
            return
        if release is None:
            self._refuse_busy(request, busy)
            return
        with self._live_changed:
            self._connection_releases[request] = release
            self._live.add(request)
            self._live_changed.notify_all()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release_connection(request)
            self._request_done(request)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._live_changed:
                if request in self._stream_connections:
                    self._stream_connections.remove(request)
                else:
                    self._release_connection(request)
            self._request_done(request)

    def release_stream_connection(self, request):
        # Authorized streams have their own bounded per-peer capacity. They
        # must leave short-request slots available to the gate and workers.
        with self._live_changed:
            if request not in self._stream_connections:
                self._stream_connections.add(request)
                self._release_connection(request)

    def _release_connection(self, request):
        release = self._connection_releases.pop(request, None)
        if release is not None:
            release()

    def _request_done(self, request: Any) -> None:
        with self._live_changed:
            self._live.discard(request)
            self._live_changed.notify_all()

    def server_close(self) -> None:
        self.stopping.set()
        close = getattr(self.app, "close", None)
        if close is not None:
            close()
        super().server_close()

    def drain(self, timeout: float = DRAIN_TIMEOUT) -> None:
        """After serve_forever has returned: let running requests finish and
        drop idle keep-alive connections, so no handler thread is still alive
        (and possibly printing) when the process exits."""
        self.stopping.set()
        with self._live_changed:
            for request in self._live:
                try:
                    request.shutdown(socket.SHUT_RD)  # an idle read sees EOF
                except OSError:
                    pass
            if not self._live_changed.wait_for(lambda: not self._live, timeout):
                raise ServerError(f"{len(self._live)} requests still running "
                                  f"{timeout:g}s after shutdown")

    def _refuse_busy(self, request: Any, error=None) -> None:
        error = error or ActionError(ErrorCode.UNAVAILABLE,
                            f"The server-wide connection cap ({self._max_connections} connections) is full; "
                            "wait for a request to finish or close an unused connection, then retry.")
        payload = (json.dumps(error_body(error)) + "\n").encode()
        head = (f"HTTP/1.1 {error.http_status} Service Unavailable\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n").encode()
        try:
            request.settimeout(1)
            request.sendall(head + payload)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def server_bind(self) -> None:
        """Bind inside a fresh 0700 directory, set the socket's mode there,
        then link it to the published path. Binding at the path directly
        would expose the socket with the process umask until a chmod. The
        link fails, leaving the path alone, if anything already holds it.
        The staging directory sits beside the target and is named relative
        to it as given, so a relative path stays short under AF_UNIX's
        ~104-byte limit however deep the working directory is."""
        target = str(self.server_address)
        private = os.path.join(os.path.dirname(target), f".apid-{secrets.token_hex(6)}")
        staged = os.path.join(private, "s")
        try:
            os.mkdir(private, 0o700)
            os.chmod(private, 0o700)
            try:
                self.socket.bind(staged)
                os.chmod(staged, self._socket_mode)
                os.link(staged, target)
            finally:
                if os.path.lexists(staged):
                    os.unlink(staged)
                os.rmdir(private)
        except OSError as e:
            raise ServerError(f"cannot listen on {target}: {e}") from e
        self.server_address = target


def prepare_socket_path(path: Path) -> None:
    """Clear a stale socket left by a crashed server; refuse anything in use.

    A path that is not a socket, or a socket another server is listening on,
    raises ServerError and is left alone.
    """
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(mode):
        raise ServerError(f"{path} exists and is not a socket; refusing to replace it")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(str(path))
    except ConnectionRefusedError:
        path.unlink()
        return
    finally:
        probe.close()
    raise ServerError(f"another server is already listening on {path}")
