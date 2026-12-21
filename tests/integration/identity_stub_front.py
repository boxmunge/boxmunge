"""Stand-ins for the identity service's front and a project app, for the
real-Caddy gate test (tests/integration/test_identity_gate_caddy.py). Run
inside a python container: `python3 -I identity_stub_front.py front|app`.

front (port 7441): needs the proxy token (`X-Idp-Proxy`, file argument)
on every request, or 403. `GET /gate/check` answers 401 when the request
carries `X-Test-Deny` (the test's "no gate session"), else 200. Every other path echoes the
request. Every request front receives is appended to /tmp/seen.jsonl, which
the test reads back.

app (ports 8000 and 9000: the sample manifest's web and live services):
echoes the request as JSON (method, path, every header line). `?set=<n>`
adds the n-th Set-Cookie set below. A WebSocket upgrade is answered 101 with the same echo in an `X-Echo` header and the same
Set-Cookie lines, then closed.
"""
import base64
import hashlib
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SET_COOKIES = {
    "10": ["__Host-bm-gate=evil; Path=/; Secure; HttpOnly"],
    "11": ["__Host-bm-gate-txn=evil; Path=/; Secure"],
    "12": ["a=1", "__Host-bm-gate=evil", "b=2"],
    "13": [" __Host-bm-gate =evil"],
    "14": ["app_session=1; Path=/"],
    "nameless": ["=__Host-bm-gate=evil", "keep=1"],
}
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _echo(handler):
    return {"method": handler.command, "path": handler.path,
            "headers": [[k, v] for k, v in handler.headers.items()]}


class Front(BaseHTTPRequestHandler):
    token = ""

    def _any(self):
        with open("/tmp/seen.jsonl", "a") as f:
            f.write(json.dumps(_echo(self)) + "\n")
        if self.headers.get("X-Idp-Proxy") != self.token:
            return self._send(403, b"")
        if urlsplit(self.path).path == "/gate/check":
            ok = self.headers.get("X-Test-Deny") is None
            return self._send(200 if ok else 401, b"" if ok else b'{"error":"sign_in_required"}')
        self._send(200, json.dumps(_echo(self)).encode())

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _any

    def log_message(self, *args):
        pass


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        sets = SET_COOKIES.get(parse_qs(urlsplit(self.path).query).get("set", [""])[0], [])
        echo = json.dumps(_echo(self))
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            key = self.headers["Sec-WebSocket-Key"]
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.send_header("X-Echo", base64.b64encode(echo.encode()).decode())
            for line in sets:
                self.send_header("Set-Cookie", line)
            self.end_headers()
            self.close_connection = True
            return
        body = echo.encode()
        self.send_response(200)
        for line in sets:
            self.send_header("Set-Cookie", line)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    role = sys.argv[1]
    if role == "front":
        with open(sys.argv[2]) as f:
            Front.token = f.read().rstrip("\n")
        ThreadingHTTPServer(("0.0.0.0", 7441), Front).serve_forever()
    else:
        import threading
        threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 9000), App).serve_forever,
                         daemon=True).start()
        ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
