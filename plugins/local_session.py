# SPDX-License-Identifier: Apache-2.0
"""Marked fixture-only fake of the plugin-origin sign-out routes."""
import hmac
import json
import secrets
import threading
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

_LOCK = threading.Lock()
COOKIE = 'boxmunge-local-csrf'


def local_session(handler, method):
    server = handler.server
    if not getattr(server, 'fixture_controls', False):
        return False
    if handler.path not in ('/__boxmunge/csrf', '/__boxmunge/logout'):
        return False
    origin = urlsplit(server.origin)
    if (origin.scheme != 'http' or origin.hostname not in ('127.0.0.1', '::1')
            or handler.headers.get('Host') != origin.netloc or not handler._allowed()):
        handler._json(403, {'ok': False, 'error': {'message': 'TEST MODE requires the loopback dashboard origin.'}})
        return True
    if method == 'GET' and handler.path == '/__boxmunge/csrf':
        token = secrets.token_urlsafe(32)
        with _LOCK:
            tokens = getattr(server, 'local_csrf_tokens', set())
            if len(tokens) >= 64:
                handler._json(429, {'ok': False, 'error': {'message': 'Too many local CSRF tokens. Restart the fixture preview.'}})
                return True
            tokens.add(token)
            server.local_csrf_tokens = tokens
        handler._send(200, json.dumps({'csrf': token, 'test_mode': True}).encode(), 'application/json',
                      headers={'Set-Cookie': f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict'})
        return True
    if method == 'POST' and handler.path == '/__boxmunge/logout':
        token = handler.headers.get('X-CSRF-Token', '')
        jar = SimpleCookie()
        try:
            jar.load(handler.headers.get('Cookie', ''))
        except CookieError:
            jar = SimpleCookie()
        cookie = jar[COOKIE].value if COOKIE in jar else ''
        with _LOCK:
            tokens = getattr(server, 'local_csrf_tokens', set())
            valid = (handler.headers.get('Origin') == server.origin and len(token) == 43
                     and hmac.compare_digest(token, cookie) and token in tokens)
            if valid:
                tokens.remove(token)
        if not valid:
            handler._json(403, {'ok': False, 'error': {'message': 'Reload the local dashboard before signing out.'}})
            return True
        handler._send(200, b'{"test_mode":true,"signed_out":true}', 'application/json',
                      headers={'Set-Cookie': f'{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'})
        return True
    handler._json(405, {'ok': False, 'error': {'message': 'Use GET csrf followed by POST logout.'}})
    return True
