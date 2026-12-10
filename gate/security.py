# SPDX-License-Identifier: Apache-2.0
"""Cookie, CSRF, proof and abuse controls. Gate is trusted platform code."""
import base64
import hashlib
import hmac
import json
import ipaddress
import secrets
import threading
import time
from http.cookies import SimpleCookie

SESSION_COOKIE = "__Host-boxmunge-session"
LOGIN_COOKIE = "__Host-boxmunge-login-nonce"
CSRF_COOKIE = "__Host-boxmunge-csrf"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"


def cookie(name, value, *, clear=False, same_site="Strict", max_age=604800):
    return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={0 if clear else max_age}"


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


def address_key(value):
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                return str(address.ipv4_mapped)
            return str(ipaddress.ip_network(str(address) + "/64", strict=False))
        return str(address)
    except ValueError:
        return "unknown"


class Limits:
    def __init__(self, *, clock=time.monotonic):
        self.clock, self.lock, self.records = clock, threading.Lock(), {}

    def attempt(self, ip, purpose="login"):
        key = (purpose, address_key(ip))
        with self.lock:
            now = self.clock()
            self.records = {k: v for k, v in self.records.items() if now - v[0] < 300}
            if key not in self.records and len(self.records) >= 4096:
                del self.records[next(iter(self.records))]
            record = self.records.setdefault(key, [now, 0])
            if record[1] >= 12:
                raise ValueError("Too many attempts from this address. Wait five minutes and try again.")
            record[1] += 1
