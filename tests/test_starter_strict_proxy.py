# SPDX-License-Identifier: Apache-2.0
"""Strict fixture admission uses the installed verifier and fresh proof forwarding."""
import json
import time

import pytest

from boxmunge.api.admission import canonical
from boxmunge.api.dev.fixture import make_fixture
from boxmunge.api.sessions import make_proof
from plugins.strict_dev import build_strict, backend_origin


def test_proxy_backend_is_explicit_loopback_only():
    assert backend_origin('http://127.0.0.1:47479') == 'http://127.0.0.1:47479'
    for value in ['https://example.com', 'http://localhost:1234', 'http://127.0.0.1:1/path', 'http://127.0.0.1:1?x=1']:
        with pytest.raises(ValueError):
            backend_origin(value)


def test_strict_fixture_checks_missing_expired_wrong_plugin_and_replayed_proofs(tmp_path, monkeypatch):
    root = tmp_path / 'fixture'
    paths = make_fixture(root)
    from tests.userns_helpers import ready_dev_box
    ready_dev_box(paths, monkeypatch)
    app = build_strict(root, 'dashboard-starter')
    proof = lambda **kw: make_proof(app.auth.sessions.key, app.session, kw.pop('plugin', 'dashboard-starter'), **kw)
    # Read the browser-bound current session through the actual proof consumer.
    def session(token=None):
        return app.handle('POST', '/v1/session', canonical({'session_proof': token} if token else {}).encode())
    assert session()[0] == 401
    assert session(proof(now=int(time.time()) - 100))[0] == 401
    assert session(proof(plugin='other-ui'))[0] == 401
    token = proof()
    assert session(token)[0] == 200
    assert session(token)[0] == 401
    assert app.handle('GET', '/v1/ui', b'')[1]['data']['strict_proofs'] is True
    params = {'action': 'app.action', 'params': {'project': 'shop', 'name': 'reset', 'arguments': '{"amount":1}'}}
    # The legacy fixture would replace all these supplied proofs.
    for token in [None, proof(now=int(time.time()) - 100), proof(plugin='other-ui')]:
        document = {**params, **({'session_proof': token} if token else {})}
        assert app.handle('POST', '/v1/approvals', canonical(document).encode())[0] == 401


def test_proxy_maps_origin_and_cookies_and_injects_fresh_verifiable_proof(tmp_path, monkeypatch):
    from email.message import Message
    from plugins.strict_dev import Proxy
    from tests.userns_helpers import ready_dev_box
    paths = make_fixture(tmp_path / 'fixture')
    ready_dev_box(paths, monkeypatch)
    app = build_strict(paths.root, 'dashboard-starter')
    proxy = Proxy(app, 'http://127.0.0.1:47479')
    proxy.origin = 'http://127.0.0.1:47480'
    cookie = proxy.login()
    headers = Message()
    headers['Host'] = '127.0.0.1:47480'
    headers['Origin'] = proxy.origin
    headers['Cookie'] = f'boxmunge-strict-test={cookie}; app=visible'
    headers['X-Forwarded-Host'] = 'outside.test'
    session = proxy.session(headers)
    first = proxy.headers(headers, session)
    second = proxy.headers(headers, session)
    assert first['Origin'] == proxy.backend
    assert first['Host'] == '127.0.0.1:47479'
    assert first['Cookie'] == 'app=visible'
    assert 'X-Forwarded-Host' not in first
    assert first['X-Boxmunge-Session-Proof'] != second['X-Boxmunge-Session-Proof']
    proof = first['X-Boxmunge-Session-Proof']
    assert app.handle('POST', '/v1/session', canonical({'session_proof': proof}).encode())[0] == 200
    token = proxy.csrf_token(session)
    headers.replace_header('Cookie', f'boxmunge-strict-test={cookie}; boxmunge-strict-csrf={token}')
    headers['X-CSRF-Token'] = token
    proxy.logout(session, headers)
    assert proxy.session(headers) is None
    with pytest.raises(ValueError):
        proxy.logout(session, headers)
    assert app.handle('POST', '/v1/session', canonical({'session_proof': second['X-Boxmunge-Session-Proof']}).encode())[0] == 401


def test_fresh_strict_fixture_starts_without_remap_stubs(tmp_path):
    make_fixture(tmp_path / 'fixture')
    app = build_strict(tmp_path / 'fixture', 'dashboard-starter')
    try:
        status, body = app.handle('GET', '/v1/ui', None)
        assert status == 200 and body['data']['strict_proofs'] is True
    finally:
        app.close()


def test_strict_loopback_browser_session_flow(tmp_path, monkeypatch):
    """Run explicitly where Unix and loopback socket binding is allowed."""
    import http.client
    import os
    import tempfile
    import threading
    from contextlib import ExitStack
    from http.server import ThreadingHTTPServer
    from pathlib import Path
    from urllib.parse import urlsplit
    from boxmunge.api.server import UnixHTTPServer
    from gate.dev import DevGate
    from plugins.dev_server import DevServer
    from plugins.strict_dev import Handler, Proxy
    from tests.userns_helpers import ready_dev_box
    if os.environ.get('BOXMUNGE_RUN_SOCKET_TESTS') != '1':
        pytest.skip('not run: sockets; set BOXMUNGE_RUN_SOCKET_TESTS=1 on a host allowing binding')
    paths = make_fixture(tmp_path / 'fixture')
    ready_dev_box(paths, monkeypatch)
    app = build_strict(paths.root, 'dashboard-starter')
    with ExitStack() as stack:
        short = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='bm-strict-', dir='/tmp')))
        api_socket = short / 'api.sock'
        api = stack.enter_context(UnixHTTPServer(api_socket, app, socket_mode=0o600))
        backend = stack.enter_context(DevServer(0, Path('plugins/dashboard-starter'), api_socket, controls=True))
        front = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Handler))
        front.proxy = Proxy(app, backend.origin)
        front.proxy.origin = f'http://127.0.0.1:{front.server_port}'
        backend.dev_gate_origin = front.proxy.origin
        threads = []
        for server in (api, backend):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)
            stack.callback(thread.join, 3)
            stack.callback(server.shutdown)
        front.gate = DevGate(api_socket, front.proxy.origin)
        front.gate.host = urlsplit(front.proxy.origin).netloc
        front.gate.origin = front.proxy.origin
        thread = threading.Thread(target=front.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, 3)
        stack.callback(front.shutdown)
        def fetch(path, method='GET', cookie='', **headers):
            connection = http.client.HTTPConnection('127.0.0.1', front.server_port, timeout=5)
            try:
                connection.request(method, path, headers={'Cookie': cookie, **headers})
                response = connection.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                connection.close()
        assert fetch('/api/session')[0] == 401
        assert fetch('/', **{'Sec-Fetch-Mode': 'navigate'})[0] == 303
        status, headers, _ = fetch('/__boxmunge/test-login')
        assert status == 303
        cookie = headers['Set-Cookie'].split(';')[0]
        assert fetch('/api/session', cookie=cookie)[0] == 200
        status, headers, body = fetch('/__boxmunge/csrf', cookie=cookie)
        token = json.loads(body)['csrf']
        cookie += '; ' + headers['Set-Cookie'].split(';')[0]
        assert fetch('/__boxmunge/logout', 'POST', cookie, Origin=front.proxy.origin, **{'X-CSRF-Token': token})[0] == 200
        assert fetch('/api/session', cookie=cookie)[0] == 401
