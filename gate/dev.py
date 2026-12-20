# SPDX-License-Identifier: Apache-2.0
"""Loopback-only test operator and approval pages. Excluded from the gate image."""
import argparse
import hmac
import ipaddress
import json
import re
import secrets
import socket
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from gate.app import Server
from plugins.dev_server import request_api

ASSETS = Path(__file__).parent / "dev_static"
APPROVAL = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
COOKIE = "boxmunge-test-gate"


def loopback(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("Test mode requires a literal loopback bind, such as 127.0.0.1.") from exc
    if not address.is_loopback:
        raise ValueError("Test mode refuses non-loopback binds.")
    return address


def origin(value):
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path or parsed.port is None):
        raise ValueError("Dev gate/dashboard origin must be http://LOOPBACK:PORT without a path or credentials.")
    loopback(parsed.hostname)
    return value


class DevGate:
    def __init__(self, api_socket, dashboard):
        self.api_socket, self.dashboard = api_socket, origin(dashboard)
        context = request_api(api_socket, "GET", "/v1/ui")
        data = context.get("data", {})
        if not context.get("ok") or data.get("fixture") is not True or data.get("mode") != "dev-controls":
            raise ValueError("Test gate requires a marked fixture API: start apid --dev --dev-controls or --dev-app. A production API is refused.")
        self.host, self.origin = None, None

    def _json(self, value, *, cookie=None):
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Set-Cookie"] = f"{COOKIE}={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600"
        return 200, headers, json.dumps(value).encode()

    def _csrf(self, headers):
        token = headers.get("X-CSRF-Token", "")
        jar = SimpleCookie()
        raw = headers.get("Cookie", "")
        if len(raw) > 8192 or sum(part.strip().startswith(COOKIE + "=") for part in raw.split(";")) != 1:
            raise ValueError("Reload this test page before approving.")
        try:
            jar.load(raw)
        except CookieError as exc:
            raise ValueError("Reload this test page before approving.") from exc
        expected = jar[COOKIE].value if COOKIE in jar else ""
        if (headers.get("Origin") != self.origin or headers.get("Sec-Fetch-Site") not in (None, "same-origin")
                or len(token) != 43 or not hmac.compare_digest(token, expected)):
            raise ValueError("Open this loopback test page directly before approving.")

    def handle(self, method, target, headers, body):
        if headers.get("Host") != self.host:
            return 403, {}, b"TEST MODE: unexpected loopback host."
        parsed = urlsplit(target)
        if parsed.fragment:
            raise ValueError("Test gate URLs do not take fragments.")
        path = parsed.path
        if method == "GET" and path in ("/dev.js", "/dev.css") and not parsed.query:
            filename = path[1:]
            mime = "text/javascript" if filename.endswith(".js") else "text/css"
            return 200, {"Content-Type": mime}, (ASSETS / filename).read_bytes()
        if method == "GET" and (path in ("/", "/login") or path.startswith("/approve/")):
            if parsed.query or path.startswith("/approve/") and not APPROVAL.fullmatch(path.removeprefix("/approve/")):
                raise ValueError("Choose a test approval from your dashboard.")
            return 200, {"Content-Type": "text/html; charset=utf-8"}, (ASSETS / "index.html").read_bytes()
        if method == "GET" and path == "/api/context" and not parsed.query:
            token = secrets.token_urlsafe(32)
            return self._json({"test_mode": True, "operator": "Test operator", "signed_in": True,
                               "dashboard": self.dashboard, "csrf": token}, cookie=token)
        if method == "GET" and path == "/api/approval":
            values = parse_qs(parsed.query, strict_parsing=True, max_num_fields=1)
            if set(values) != {"id"} or len(values["id"]) != 1 or not APPROVAL.fullmatch(values["id"][0]):
                raise ValueError("Send one test approval id.")
            result = request_api(self.api_socket, "GET", "/v1/dev/approval/" + values["id"][0])
            if not result.get("ok"):
                raise ValueError(result.get("error", {}).get("message", "Test approval is unavailable."))
            return self._json(result["data"])
        if method == "POST" and path == "/api/approve" and not parsed.query:
            self._csrf(headers)
            params = json.loads(body)
            if (not isinstance(params, dict) or set(params) != {"approval_id"}
                    or not isinstance(params["approval_id"], str) or not APPROVAL.fullmatch(params["approval_id"])):
                raise ValueError("Send one test approval id.")
            result = request_api(self.api_socket, "POST", "/v1/dev/approval", document=params)
            if not result.get("ok"):
                raise ValueError(result.get("error", {}).get("message", "Test approval was refused."))
            destination = {"dashboard": self.dashboard + "/"}
            if "return_to" in result["data"]:
                from boxmunge.api.ceremonies import return_path
                destination["return_to"] = self.dashboard + return_path(result["data"]["return_to"])
            return self._json({"approved": True, "test_mode": True, **destination})
        return 404, {"Content-Type": "text/html; charset=utf-8"}, (ASSETS / "index.html").read_bytes()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dev", action="store_true", required=True)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=47480)
    parser.add_argument("--socket", type=Path, required=True, help="marked fixture apid socket")
    parser.add_argument("--dashboard-origin", default="http://127.0.0.1:47479")
    args = parser.parse_args(argv)
    try:
        address = loopback(args.bind)
        if not 0 <= args.port <= 65535:
            raise ValueError("Choose a valid loopback TCP port.")
        gate = DevGate(args.socket, args.dashboard_origin)
        class DevServer(Server):
            address_family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
        with DevServer((str(address), args.port), gate) as server:
            host = f"[{address}]" if address.version == 6 else str(address)
            gate.host = f"{host}:{server.server_port}"
            gate.origin = "http://" + gate.host
            print(f"TEST MODE: signed in as Test operator at {gate.origin}; no passkey. Local app actions may change dev data.", flush=True)
            server.serve_forever(poll_interval=.2)
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
