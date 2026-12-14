# SPDX-License-Identifier: Apache-2.0
"""Loopback test gate for a custom backend, with real one-use proof admission.

Run as python -m plugins.strict_dev. This fixture-only process owns its API
socket and proxies one explicitly selected loopback HTTP backend.
"""
import argparse
import hmac
import http.client
import json
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from boxmunge.api.dev.controls import ControlsApp, build
from boxmunge.api.server import ApiApp, UnixHTTPServer, prepare_socket_path
from boxmunge.api.sessions import make_proof
from gate.dev import DevGate, origin as backend_origin

COOKIE = 'boxmunge-strict-test'
CSRF = 'boxmunge-strict-csrf'
MAX_BODY = 65536
HOPS = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length'}


class StrictControls(ControlsApp):
    def _route(self, method, path, body):
        if method == 'GET' and path == '/v1/ui':
            status, result = super()._route(method, path, body)
            result['data']['strict_proofs'] = True
            return status, result
        if method == 'POST' and (path == '/v1/approvals' or path.startswith('/v1/actions/')):
            status, response = ApiApp._route(self, method, path, body)
            if status == 202 and self.worker_slots.acquire(blocking=False):
                threading.Thread(target=self._run, args=(response['data']['id'],), daemon=True).start()
            return status, response
        return super()._route(method, path, body)


def build_strict(root, plugin, *, dev_apps=()):
    from boxmunge.userns.offset import RemapError
    try:
        legacy = build(root, plugin, dev_apps=dev_apps)
    except RemapError as error:
        raise ValueError("Strict fixture startup needs the core dev-controls key provisioning fix: "
                         "the current builder requests offset zero but AppKeys requires a remapped host. "
                         "Do not remap your laptop to run this fixture.") from error
    return StrictControls(legacy._invoker, legacy._principal, legacy.auth, legacy.device,
                          legacy.session, local_projects=legacy.local_projects)


class Proxy:
    def __init__(self, app, backend):
        self.app, self.backend = app, backend_origin(backend)
        self.origin = None
        self.sessions, self.csrf = {}, {}
        self.lock = threading.Lock()

    def login(self):
        sessions = self.app.auth.sessions
        host = 'ui.fixture.example.test'
        credential = sessions.touch(self.app.session, host)['credential']
        code = sessions.issue_code(credential, host, '0' * 64)
        session = sessions.exchange(code, host, '0' * 64)
        cookie = secrets.token_urlsafe(32)
        with self.lock:
            self.sessions[cookie] = session
        return cookie

    def session(self, headers):
        jar = SimpleCookie()
        jar.load(headers.get('Cookie', ''))
        token = jar[COOKIE].value if COOKIE in jar else ''
        with self.lock:
            session = self.sessions.get(token)
        if not session:
            return None
        try:
            self.app.auth.sessions.touch(session, 'ui.fixture.example.test')
        except ValueError:
            return None
        return session

    def proof(self, session):
        return make_proof(self.app.auth.sessions.key, session, self.app._principal.name)

    def csrf_token(self, session):
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.csrf[token] = (session, time.monotonic() + 60)
            self.csrf = {k: v for k, v in self.csrf.items() if v[1] > time.monotonic()}
        return token

    def logout(self, session, headers):
        token = headers.get('X-CSRF-Token', '')
        jar = SimpleCookie()
        jar.load(headers.get('Cookie', ''))
        cookie = jar[CSRF].value if CSRF in jar else ''
        if not token or not hmac.compare_digest(token, cookie):
            raise ValueError('Reload the local dashboard before signing out.')
        with self.lock:
            expected = self.csrf.pop(token, None)
            if not expected or expected[0] != session or expected[1] <= time.monotonic():
                raise ValueError('The local CSRF token expired or was already used.')
            self.sessions = {k: v for k, v in self.sessions.items() if v != session}
        self.app.auth.sessions.revoke(session)

    def headers(self, incoming, session):
        parsed = urlsplit(self.backend)
        outgoing = {key: value for key, value in incoming.items()
                    if key.lower() not in HOPS | {'host', 'origin', 'cookie', 'x-boxmunge-session-proof'}
                    and not key.lower().startswith('x-forwarded-')}
        outgoing['Accept-Encoding'] = 'identity'
        outgoing['Host'] = parsed.netloc
        outgoing['X-Boxmunge-Session-Proof'] = self.proof(session)
        if incoming.get('Origin'):
            outgoing['Origin'] = self.backend
        jar = SimpleCookie()
        jar.load(incoming.get('Cookie', ''))
        cookies = '; '.join(m.OutputString() for key, m in jar.items() if key not in {COOKIE, CSRF})
        if cookies:
            outgoing['Cookie'] = cookies
        return outgoing


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def send(self, status, body=b'', headers=None):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Boxmunge-Test-Mode', 'strict-loopback')
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def handle_request(self):
        proxy = self.server.proxy
        self.close_connection = True
        try:
            parsed = urlsplit(self.path)
            expected = urlsplit(proxy.origin).netloc
            if (parsed.scheme or parsed.netloc or not self.path.startswith('/') or self.path.startswith('//')
                    or self.headers.get_all('Host') != [expected]
                    or self.headers.get('Origin', proxy.origin) != proxy.origin
                    or self.headers.get('Sec-Fetch-Site', 'same-origin') not in ('same-origin', 'none')
                    or self.headers.get('X-Boxmunge-Session-Proof')):
                self.send(403, b'TEST MODE: open the loopback gate directly.')
                return
            length = self.headers.get_all('Content-Length') or ['0']
            if len(length) != 1 or not length[0].isdigit() or int(length[0]) > MAX_BODY or self.headers.get('Transfer-Encoding'):
                self.send(400, b'Send one bounded body.')
                return
            body = self.rfile.read(int(length[0]))
            if len(body) != int(length[0]):
                raise ValueError('Request body is incomplete.')
            if self.command not in ('GET', 'HEAD') and self.headers.get_all('Origin') != [proxy.origin]:
                self.send(403, b'An exact loopback Origin is required.')
                return
            if parsed.path == '/__boxmunge/test-login' and self.command == 'GET':
                # A deliberate local test-operator entry point, never real login.
                token = proxy.login()
                self.send(303, headers={'Location': '/', 'Set-Cookie': f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict'})
                return
            session = proxy.session(self.headers)
            if not session:
                if self.command == 'GET' and self.headers.get('Sec-Fetch-Mode') == 'navigate':
                    self.send(303, headers={'Location': '/__boxmunge/test-login'})
                else:
                    self.send(401, b'{"ok":false,"error":{"message":"TEST MODE: open /__boxmunge/test-login to sign in."}}', {'Content-Type': 'application/json'})
                return
            if self.path == '/__boxmunge/csrf' and self.command == 'GET':
                token = proxy.csrf_token(session)
                self.send(200, json.dumps({'csrf': token, 'test_mode': True}).encode(), {'Content-Type': 'application/json', 'Set-Cookie': f'{CSRF}={token}; Path=/; HttpOnly; SameSite=Strict'})
                return
            if self.path == '/__boxmunge/logout' and self.command == 'POST':
                proxy.logout(session, self.headers)
                self.send(200, b'{}', {'Content-Type': 'application/json', 'Set-Cookie': f'{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'})
                return
            if parsed.path.startswith('/approve/') or parsed.path in ('/dev.js', '/dev.css', '/api/context', '/api/approve') or parsed.path == '/api/approval' and self.command == 'GET':
                status, headers, payload = self.server.gate.handle(self.command, self.path, dict(self.headers), body)
                self.send(status, payload, headers)
                return
            self.relay(proxy, session, body)
        except (ValueError, KeyError) as error:
            self.send(400, json.dumps({'ok': False, 'error': {'message': str(error)}}).encode(), {'Content-Type': 'application/json'})
        except (OSError, http.client.HTTPException):
            self.send(502, b'TEST MODE: cannot reach the selected loopback backend.')

    def relay(self, proxy, session, body):
        target = urlsplit(proxy.backend)
        connection = http.client.HTTPConnection(target.hostname, target.port, timeout=30)
        try:
            connection.request(self.command, self.path, body=body or None, headers=proxy.headers(self.headers, session))
            response = connection.getresponse()
            if response.getheader('Content-Type', '').startswith('text/html') and self.command != 'HEAD':
                payload = response.read(8 * 1024 * 1024 + 1)
                if len(payload) > 8 * 1024 * 1024:
                    raise ValueError('The test backend HTML exceeded 8 MiB.')
                marker = b'<aside role="status">TEST MODE: strict loopback gate; no real passkey. Local app actions may change dev data.</aside>'
                payload = payload.replace(b'<body>', b'<body>' + marker, 1) if b'<body>' in payload else marker + payload
                headers = {k: v for k, v in response.getheaders() if k.lower() not in HOPS | {'cache-control'}}
                self.send(response.status, payload, headers)
                return
            self.send_response(response.status)
            self.send_header('X-Boxmunge-Test-Mode', 'strict-loopback')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            for key, value in response.getheaders():
                if key.lower() in HOPS | {'cache-control'}:
                    continue
                if key.lower() == 'location' and value.startswith(proxy.backend + '/'):
                    value = proxy.origin + value[len(proxy.backend):]
                self.send_header(key, value)
            self.end_headers()
            if self.command == 'HEAD':
                return
            while chunk := response.read1(65536):
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            connection.close()

    do_GET = handle_request
    do_POST = handle_request
    do_PUT = handle_request
    do_DELETE = handle_request
    do_HEAD = handle_request

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('--backend', required=True, type=backend_origin)
    parser.add_argument('--plugin', default='dashboard-starter')
    parser.add_argument('--port', default=47480, type=int)
    parser.add_argument('--dev-app', action='append', default=[])
    args = parser.parse_args()
    app = build_strict(args.fixture, args.plugin, dev_apps=args.dev_app)
    prepare_socket_path(args.socket)
    with UnixHTTPServer(args.socket, app, socket_mode=0o600) as api:
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        try:
            with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
                server.daemon_threads = True
                server.proxy = Proxy(app, args.backend)
                server.proxy.origin = f'http://127.0.0.1:{server.server_port}'
                server.gate = DevGate(args.socket, server.proxy.origin)
                server.gate.host = urlsplit(server.proxy.origin).netloc
                server.gate.origin = server.proxy.origin
                print(f'TEST MODE strict proof gate: {server.proxy.origin}; API socket {args.socket}; backend {args.backend}', flush=True)
                server.serve_forever(poll_interval=.2)
        finally:
            api.shutdown()
            thread.join(timeout=5)
            args.socket.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
