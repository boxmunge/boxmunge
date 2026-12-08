# SPDX-License-Identifier: Apache-2.0
"""Cookie, CSRF, proof and abuse controls. Gate is trusted platform code."""
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from http.cookies import SimpleCookie

SESSION_COOKIE = "__Host-boxmunge-session"
CSRF_COOKIE = "__Host-boxmunge-csrf"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"


def cookie(name, value, *, clear=False):
    return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={0 if clear else 604800}"


def read_cookie(headers, name):
    raw = headers.get("Cookie", "")
    # Refuse duplicates instead of letting a proxy/browser choose a winner.
    if len(raw) > 8192 or sum(part.strip().startswith(name + "=") for part in raw.split(";")) != 1:
        return ""
    jar = SimpleCookie()
    try:
        jar.load(raw)
        value = jar[name].value
        return value if len(value) <= 128 else ""
    except (ValueError, KeyError):
        return ""


def check_csrf(headers, host):
    token = read_cookie(headers, CSRF_COOKIE)
    if (headers.get("Origin") != "https://" + host or len(token) < 32
            or not hmac.compare_digest(token, headers.get("X-CSRF-Token", ""))
            or headers.get("Sec-Fetch-Site") not in (None, "same-origin")):
        raise ValueError("The browser security check failed. Reload this page and try again.")


def proof(key, session, plugin, *, now=None):
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    payload = {"session": hashlib.sha256(session.encode()).hexdigest(), "plugin": plugin,
               "expires": int(time.time() if now is None else now) + 60, "nonce": secrets.token_hex(16)}
    body = encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    return body + "." + encode(hmac.digest(key, body.encode(), "sha256"))


class Limits:
    def __init__(self, *, clock=time.monotonic):
        self.clock, self.lock, self.records = clock, threading.Lock(), {}

    def attempt(self, ip):
        with self.lock:
            now = self.clock()
            self.records = {k: v for k, v in self.records.items() if now - v[0] < 300}
            if ip not in self.records and len(self.records) >= 4096:
                raise ValueError("Login is busy. Wait five minutes and try again.")
            record = self.records.setdefault(ip, [now, 0, 0])
            if record[1] >= 12 or sum(v[1] for v in self.records.values()) >= 240:
                raise ValueError("Too many login attempts. Wait five minutes and try again.")
            record[1] += 1

    def failure(self, ip):
        with self.lock:
            record = self.records.get(ip)
            if record is None:
                return False
            record[2] += 1
            return record[2] == 5
