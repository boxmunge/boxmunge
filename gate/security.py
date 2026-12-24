# SPDX-License-Identifier: Apache-2.0
"""Cookie, CSRF, proof and abuse controls. Gate is trusted platform code."""
import base64
import hashlib
import hmac
import html
import json
import re
import ipaddress
import secrets
import threading
import time
from datetime import datetime
from email.message import Message
from http.cookies import SimpleCookie

from gate.client import ApidRefused, ScreenNetworkRefused
from gate.wall_paths import wall_path_allowed

WALL_COOKIE = "__Host-boxmunge-wall"
WALL_MAX_AGE = 400 * 86400
WALL_REFRESH = 30 * 86400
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


def _wall_signature(key, host, value):
    return base64.urlsafe_b64encode(hmac.digest(key, ('wall-cookie:'+host+':'+value).encode(), 'sha256')).rstrip(b'=').decode()


def wall_cookie(key, host, secret, *, now=None):
    expires = int(time.time() if now is None else now) + WALL_MAX_AGE
    value = secret + '.' + str(expires)
    return cookie(WALL_COOKIE, value+'.'+_wall_signature(key, host, value), max_age=WALL_MAX_AGE)


class WallPairingRequired(ValueError):
    """The cookie signature no longer matches this gate's proof key."""


def _wall_bearer(key, host, value):
    match = re.fullmatch(r'([A-Za-z0-9_-]{43})\.([0-9]{1,12})\.([A-Za-z0-9_-]{43})', value)
    if match is None:
        raise ValueError('Invalid status screen cookie.')
    secret, expires, signature = match.groups()
    if not hmac.compare_digest(signature, _wall_signature(key, host, secret+'.'+expires)):
        raise WallPairingRequired('Status screen cookie signature no longer matches.')
    remaining = int(expires) - int(time.time())
    if not 0 < remaining <= WALL_MAX_AGE:
        raise ValueError('Status screen cookie expired.')
    return secret, remaining < WALL_REFRESH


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


# What a gate page may ask of apid, and which attempt limit it counts against.
# The Approvals page has a limit for each step, so a list of requests can be
# worked through in one visit.
OPERATIONS = {
    "login.start": "login", "login.complete": "login", "enroll.options": "login", "enroll.complete": "login",
    "approval.options": "approval", "approval.complete": "approval",
    **{name: name for name in ("access.open.start", "access.open.complete", "access.list", "access.deny",
                               "access.approve.options", "access.approve.complete")}}
WITH_ADDRESS = frozenset({"login.start", "login.complete", "approval.complete", "access.open.start",
                          "access.open.complete", "access.approve.complete"})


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


WALL_UNAVAILABLE = b'The gate cannot reach apid. Inspect systemctl status boxmunge-apid-gate.service over SSH.'


WALL_NEXT = '<p>Ask the owner to create a new status screen from the dashboard.</p>'


def wall_ended(*, heading='This status screen was turned off by the owner.', action=WALL_NEXT, clear=True):
    # Shown on the display itself: plain text only, nothing to click.
    return 401, {'Content-Type': 'text/html; charset=utf-8',
                 **({'Set-Cookie': cookie(WALL_COOKIE, '', clear=True)} if clear else {})}, (
        b'<!doctype html><html lang="en"><meta charset="utf-8"><title>Status screen unavailable</title>'
        b'<h1>'+heading.encode()+b'</h1>'+action.encode()+b'</html>')


def _one(headers, name):
    # Request headers are an email.message.Message (http.server's type), which keeps duplicates.
    values = headers.get_all(name, [])
    return values[0] if len(values) == 1 else None


def client_address(headers):
    """The client address Caddy set from {client_ip}: the peer, or the visitor
    behind a CDN only once cdn.trusted_proxies names it. Caddy replaces any
    X-Real-IP the client sent; X-Forwarded-For is never read. A missing or
    repeated header is empty, which a network-limited screen refuses."""
    value = _one(headers, 'X-Real-IP')
    return value[:64] if value else ''


def wall_network(headers, *, pairing=False):
    """Shown on the display: the screen is limited to other networks. The
    pairing (cookie, or the unused link) is kept for an allowed network."""
    try:
        seen = 'This display reaches the box from ' + html.escape(str(ipaddress.ip_address(client_address(headers)))) + '.'
    except ValueError:
        seen = 'The box could not read this display\'s network address.'
    after = ('The link was not used: it still works from an allowed network until it expires.' if pairing
             else 'This page checks again every minute.')
    refresh = b'' if pairing else b'<meta http-equiv="refresh" content="60">'
    return 403, {'Content-Type': 'text/html; charset=utf-8'}, (
        b'<!doctype html><html lang="en"><meta charset="utf-8">' + refresh +
        b'<title>Status screen unavailable</title>'
        b'<h1>This status screen is limited to other networks.</h1>'
        b'<p>The owner allowed it only from certain networks. ' + seen.encode() + b'</p>'
        b'<p>Connect this display to an allowed network, or ask the owner to add this one. ' + after.encode() + b'</p></html>')


def _wall_expiry_valid(value):
    if not isinstance(value, str) or not re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z', value):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def wall_forward(gate, host, headers, secret):
    uri, method = _one(headers, 'X-Forwarded-Uri'), _one(headers, 'X-Forwarded-Method')
    if method not in ('GET', 'HEAD') or not wall_path_allowed(uri):
        return 403, {}, b'This request is unavailable on a status screen.'
    try:
        secret, refresh = _wall_bearer(gate.proof_key, host, secret)
    except WallPairingRequired:
        return wall_ended(heading='This status screen needs to be paired again.',
                          action='<p>Ask the owner to create a new status screen link and open it on this browser.</p>')
    except ValueError:
        return wall_ended(heading='This status screen is not valid.')
    try:
        result = gate.check('wall.check', host, secret, client_address(headers))
    except ApidRefused as exc:
        return 503, {}, str(exc)[:300].encode()
    except OSError:
        return 503, {}, WALL_UNAVAILABLE
    except ScreenNetworkRefused:
        return wall_network(headers)
    except ValueError as exc:
        from gate.app import UpstreamBusy
        if isinstance(exc, UpstreamBusy):
            raise
        return wall_ended()
    if (not isinstance(result, dict) or set(result) != {'layout', 'project', 'plugin', 'expires'}
            or not _wall_expiry_valid(result['expires'])
            or result['plugin'] != gate.hosts.get(host)
            or not isinstance(result['layout'], str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,62}', result['layout'])
            or result['project'] is not None and (not isinstance(result['project'], str)
                or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', result['project']))):
        return 503, {}, WALL_UNAVAILABLE
    response = {'Set-Cookie': wall_cookie(gate.proof_key, host, secret)} if refresh else {}
    if uri == '/':
        return 303, {**response, 'Location': '/wall/'}, b''
    binding = result['layout'] + ('@'+result['project'] if result['project'] is not None else '')
    return 200, {**response, 'X-Boxmunge-Wall': binding,
                 'X-Boxmunge-Wall-Expires': result['expires']}, b''


def wall_exchange(gate, host, headers, query):
    # An owner session in this browser is neither read nor changed: screen routes ignore it.
    values = query.get('code', [])
    if set(query) != {'code'} or len(values) != 1 or not re.fullmatch(r'[A-Z2-7]{4}(?:-[A-Z2-7]{4}){2}', values[0]):
        return 400, {}, b'This status screen link is invalid. Create a new one.'
    gate.limits.attempt(headers.get('X-Real-IP', 'unknown'), 'exchange')
    try:
        result = gate._apid('wall.exchange', {'host': host, 'code': values[0], 'address': client_address(headers)})
    except ApidRefused as exc:
        return 503, {}, str(exc)[:300].encode()
    except OSError:
        return 503, {}, WALL_UNAVAILABLE
    except ScreenNetworkRefused:
        return wall_network(headers, pairing=True)
    except ValueError as exc:
        from gate.app import UpstreamBusy
        if isinstance(exc, UpstreamBusy):
            raise
        screen = read_cookie(headers, WALL_COOKIE)
        if screen:
            probe = Message()
            probe['X-Forwarded-Uri'], probe['X-Forwarded-Method'] = '/wall/', 'GET'
            if client_address(headers):
                probe['X-Real-IP'] = client_address(headers)
            checked = wall_forward(gate, host, probe, screen)
            if checked[0] == 200:
                from gate.app import ASSETS
                return 200, {'Content-Type': 'text/html; charset=utf-8'}, (ASSETS / 'wall-session.html').read_bytes()
            if checked[0] == 503:
                return checked
        return wall_ended(heading='This pairing link has been used.', clear=False)
    if (not isinstance(result, dict) or set(result) != {'session'} or not isinstance(result['session'], str)
            or not re.fullmatch('[A-Za-z0-9_-]{43}', result['session'])):
        return 503, {}, WALL_UNAVAILABLE
    from gate.app import ASSETS
    return 200, {'Content-Type': 'text/html; charset=utf-8',
                 'Set-Cookie': wall_cookie(gate.proof_key, host, result['session'])}, (ASSETS / 'wall-session.html').read_bytes()
