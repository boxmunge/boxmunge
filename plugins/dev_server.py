# SPDX-License-Identifier: Apache-2.0
"""Local-only, read-only fixture adapter for the two reference plugins.

Run from the repository root. This is a development tool, not a production
web server or a replacement for the passkey gate. Only explicit observe
routes are forwarded; no browser-selected action name reaches apid.
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from boxmunge.api.dev.fixture import FixtureError, require_fixture

ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
ROUTES = {
    "/api/status": ("status.get", ()),
    "/api/health": ("health.get", ()),
    "/api/jobs": ("jobs.list", ()),
    "/api/project": ("project.get", ("project",)),
    "/api/security": ("security.project", ("project",)),
    "/api/events": ("job.events", ("id",)),
}
MAX_RESPONSE = 4 * 1024 * 1024
PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
JOB = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")


class UpstreamError(Exception):
    """The fixture daemon did not return a bounded JSON response."""


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: Path) -> None:
        super().__init__("localhost", timeout=5)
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


def request_api(path: Path, method: str, target: str, params: dict | None = None) -> dict:
    connection = UnixConnection(path)
    try:
        body = json.dumps({"params": params}) if params is not None else None
        connection.request(method, target, body=body,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise UpstreamError("apid response exceeds 4 MiB; narrow the fixture data")
        if response.getheader("Content-Type", "").split(";", 1)[0] != "application/json":
            raise UpstreamError("apid returned a non-JSON response; restart boxmunge-apid --dev")
        document = json.loads(data)
        if not isinstance(document, dict) or not isinstance(document.get("ok"), bool):
            raise UpstreamError("apid returned an invalid envelope; restart boxmunge-apid --dev")
        return document
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise UpstreamError(
            "Cannot read the fixture API. Start boxmunge-apid --dev with this --socket "
            f"and retry ({type(exc).__name__}).") from exc
    finally:
        connection.close()


def route_api(target: str) -> tuple[str, dict]:
    parsed = urlsplit(target)
    if parsed.path not in ROUTES:
        raise ValueError("Unknown read route; use the dashboard's project and job links.")
    action, required = ROUTES[parsed.path]
    query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=4)
    if set(query) != set(required) or any(len(value) != 1 for value in query.values()):
        raise ValueError(f"Expected only {', '.join(required) or 'no query parameters'}.")
    params = {key: value[0] for key, value in query.items()}
    if "project" in params and not PROJECT.fullmatch(params["project"]):
        raise ValueError("Invalid project name; choose a project from the overview.")
    if "id" in params and not JOB.fullmatch(params["id"]):
        raise ValueError("Invalid job id; choose a job from Recent jobs.")
    if action == "jobs.list":
        params["limit"] = 12
    return action, params


class DevServer(ThreadingHTTPServer):
    def __init__(self, port: int, assets: Path, api_socket: Path) -> None:
        self.assets, self.api_socket = assets, api_socket
        self.slots = threading.BoundedSemaphore(12)
        self.streams: set[UnixConnection] = set()
        self.stream_lock = threading.Lock()
        self.closing = threading.Event()
        super().__init__(("127.0.0.1", port), Handler)
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.host}"

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Busy\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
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


class Handler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(5)

    def _allowed(self) -> bool:
        # Prevent cross-origin reads and DNS rebinding of the loopback tool.
        return (self.headers.get_all("Host") == [self.server.host]
                and self.headers.get("Origin", self.server.origin) == self.server.origin
                and self.headers.get("Sec-Fetch-Site", "same-origin") in
                ("same-origin", "none"))

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; "
                         "style-src 'self'; connect-src 'self'; img-src 'self'; "
                         "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, document: dict) -> None:
        self._send(status, json.dumps(document).encode(), "application/json")

    def do_GET(self) -> None:
        if not self._allowed():
            self._json(403, {"ok": False, "error": {"message":
                f"Open {self.server.origin} directly; cross-origin fixture access is refused."}})
            return
        try:
            parsed = urlsplit(self.path)
            if parsed.path in ("/api/live", "/api/job-stream"):
                self._stream(parsed)
                return
            if self.path in ASSETS:
                filename, content_type = ASSETS[self.path]
                self._send(200, (self.server.assets / filename).read_bytes(), content_type)
                return
            action, params = route_api(self.path)
            document = request_api(self.server.api_socket, "POST", f"/v1/actions/{action}", params)
            self._json(200 if document["ok"] else 502, document)
        except ValueError as exc:
            self._json(400, {"ok": False, "error": {"message": str(exc)}})
        except (UpstreamError, OSError) as exc:
            self._json(502, {"ok": False, "error": {"message": str(exc)}})

    def _stream(self, parsed) -> None:
        query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=2)
        if parsed.path == "/api/live":
            if query:
                raise ValueError("Fleet streams take no query parameters.")
            target = "/v1/events"
        else:
            if set(query) != {"id"} or len(query["id"]) != 1 or not JOB.fullmatch(query["id"][0]):
                raise ValueError("Choose a job from Recent jobs to open its event stream.")
            target = f"/v1/jobs/{query['id'][0]}/events"
        last = self.headers.get_all("Last-Event-ID")
        if last and (len(last) != 1 or not re.fullmatch(r"0|[1-9][0-9]{0,15}", last[0])):
            raise ValueError("Invalid Last-Event-ID; reopen the job stream.")
        connection = UnixConnection(self.server.api_socket)
        with self.server.stream_lock:
            self.server.streams.add(connection)
        started = False
        response = None
        try:
            if self.server.closing.is_set():
                raise UpstreamError("Preview is stopping; restart it before reconnecting.")
            connection.request("GET", target, headers={"Last-Event-ID": last[0]} if last else {})
            connection.sock.settimeout(15)
            # HTTPConnection drops its socket reference on a close-delimited
            # response. Keep a separate descriptor so shutdown can interrupt
            # the response read, even while its file object owns the socket.
            with self.server.stream_lock:
                if self.server.closing.is_set():
                    raise UpstreamError("Preview is stopping; restart it before reconnecting.")
                connection.stream_transport = connection.sock.dup()
            response = connection.getresponse()
            if response.status != 200 or response.getheader("Content-Type") != "text/event-stream":
                raise UpstreamError("apid refused the event stream; restart boxmunge-apid --dev and refresh.")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            started = True
            while line := response.readline(MAX_RESPONSE + 1):
                if len(line) > MAX_RESPONSE:
                    raise UpstreamError("An event exceeded the preview limit; narrow the fixture log.")
                self.wfile.write(line)
                self.wfile.flush()
        except (OSError, http.client.HTTPException, UpstreamError):
            if not started:
                raise UpstreamError("Cannot open the event stream. Start boxmunge-apid --dev and refresh.") from None
            try:
                body = json.dumps({"ok": False, "error": {"message":
                    "Fixture event stream disconnected; restart boxmunge-apid --dev and refresh."}})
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

    def do_POST(self) -> None:
        self._json(405, {"ok": False, "error": {"message":
            "This fixture preview is read-only. Operate calls require the planned passkey gate."}})

    def log_message(self, fmt: str, *args: object) -> None:
        # Do not echo browser-controlled targets or terminal control characters.
        print("fixture preview: request completed", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin", choices=("dashboard-starter", "badge"), required=True)
    parser.add_argument("--fixture-root", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--port", type=int, default=47413)
    args = parser.parse_args()
    if not 47000 <= args.port <= 47999:
        parser.error("--port must be between 47000 and 47999 for this local preview")
    try:
        require_fixture(args.fixture_root)
        catalog = request_api(args.socket, "GET", "/v1/actions")
        if not catalog["ok"] or catalog.get("data", {}).get("mode") != "dev":
            raise UpstreamError("This preview requires boxmunge-apid --dev, never a real box.")
        assets = Path(__file__).resolve().parent / args.plugin
        with DevServer(args.port, assets, args.socket) as server:
            print(f"FIXTURE ONLY — {server.origin} — Ctrl-C stops", file=sys.stderr)
            server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    except (FixtureError, UpstreamError, OSError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
