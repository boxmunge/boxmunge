# SPDX-License-Identifier: Apache-2.0
import logging
import hashlib

import pytest

from gate.app import Gate, UpstreamBusy
from tests.test_gate import KEY, TOKEN, headers


def make_gate(fail=None):
    calls = []
    def apid(operation, params):
        calls.append((operation, params))
        if operation == 'appearance.get':
            return {'theme': 'custom-theme', 'mode': 'auto'}
        if operation == 'themes.list':
            return {'themes': [{'id': 'custom-theme', 'builtin': False}]}
        assert operation == 'themes.asset'
        asset = params['asset']
        if fail == asset:
            raise OSError('damaged theme')
        return ({'tokens.css': b'.bm[data-theme="custom-theme"]{--bm-bg:#fff}',
                 'fonts.css': b'@font-face {font-family: "Custom Font"; src: url("fonts/x.woff2") format("woff2");}',
                 'fonts/x.woff2': b'font'}[asset], 'font/woff2' if asset.endswith('woff2') else 'text/css')
    return Gate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN), calls


def test_gate_custom_fetches_only_tokens_and_fonts():
    gate, calls = make_gate()
    status, _, page = gate.handle('GET', '/login', headers(), b'')
    assert status == 200 and b'data-theme="custom-theme"' in page
    assert b'href="/theme/tokens.css"' in page and b'href="/theme/fonts.css"' in page
    assert {p['asset'] for op, p in calls if op == 'themes.asset'} == {'tokens.css', 'fonts.css', 'fonts/x.woff2'}
    assert all(p.get('asset') != 'theme.css' for _, p in calls)
    for path, mime in [('/theme/tokens.css', 'text/css'), ('/theme/fonts.css', 'text/css'), ('/theme/fonts/x.woff2', 'font/woff2')]:
        status, response, raw = gate.handle('GET', path, headers(), b'')
        assert status == 200 and response['Content-Type'] == mime and raw
    assert gate.handle('GET', '/theme/theme.css', headers(), b'')[0] == 404
    assert gate.handle('GET', '/theme/fonts/../theme.css', headers(), b'')[0] == 404
    assert gate.handle('GET', '/theme/fonts/other.woff2', headers(), b'')[0] == 404


@pytest.mark.parametrize('fail', ['tokens.css', 'fonts.css', 'fonts/x.woff2'])
def test_gate_custom_failure_renders_auth_pages_and_logs_once(fail, caplog):
    gate, _ = make_gate(fail)
    with caplog.at_level(logging.WARNING):
        for path in ('/login', '/enroll/pending', '/approve/pending'):
            status, _, page = gate.handle('GET', path, headers(), b'')
            assert status == 200 and b'data-theme="graphite"' in page
            assert b'/theme/tokens.css' not in page
    records = [r for r in caplog.records if 'custom-theme' in r.message]
    assert len(records) == 1 and 'default' in records[0].message and 'health' in records[0].message


def test_gate_broken_catalog_uses_default_without_fetching_css(caplog):
    calls = []
    def apid(op, params):
        calls.append(op)
        if op == 'appearance.get':
            return {'theme': 'custom-theme', 'mode': 'dark'}
        if op == 'themes.list':
            return {'themes': [{'id': 'custom-theme', 'builtin': False, 'error': 'theme.css missing'}]}
        pytest.fail('A broken theme must not be fetched')
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    status, _, raw = gate.handle('GET', '/login', headers(), b'')
    assert status == 200 and b'data-theme="graphite"' in raw
    assert calls == ['appearance.get', 'themes.list'] and 'custom-theme' in caplog.text


@pytest.mark.parametrize('asset,mime', [('tokens.css', 'text/css'), ('fonts.css', 'text/css'), ('fonts/x.woff2', 'font/woff2')])
def test_gate_client_uses_only_bounded_gets(monkeypatch, asset, mime):
    import io
    from gate import client
    calls = []
    class Response(io.BytesIO):
        status = 200
        def getheader(self, key): return mime if key == "Content-Type" else '"' + hashlib.sha256(b"asset").hexdigest() + '"'
    class Connection:
        def __init__(self, path): pass
        def request(self, *args): calls.append(args)
        def getresponse(self): return Response(b'asset')
        def close(self): pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    apid = client.Apid('unused')
    assert apid('themes.asset', {'id': 'custom-theme', 'asset': asset}) == (b'asset', mime)
    assert calls == [('GET', '/v1/themes/custom-theme/' + asset)]
    with pytest.raises(ValueError):
        apid('themes.asset', {'id': 'custom-theme', 'asset': 'theme.css'})
    assert len(calls) == 1


@pytest.mark.parametrize('fault', ['size', 'mime', 'status', 'http'])
def test_gate_client_refuses_unusable_theme_assets(monkeypatch, fault):
    import io
    import http.client
    from gate import client
    class Response(io.BytesIO):
        status = 404 if fault == 'status' else 200
        def getheader(self, key): return 'text/html' if fault == 'mime' else 'text/css'
        def read(self, limit):
            if fault == 'http':
                raise http.client.IncompleteRead(b'bad')
            return super().read(limit)
    class Connection:
        def __init__(self, path): pass
        def request(self, *args): pass
        def getresponse(self): return Response(b'x' * (1024 * 1024 + 1) if fault == 'size' else b'asset')
        def close(self): pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    with pytest.raises(OSError if fault == 'http' else ValueError):
        client.Apid('unused')('themes.asset', {'id': 'custom-theme', 'asset': 'tokens.css'})


@pytest.mark.parametrize('failure', [OSError('apid unavailable'), UpstreamBusy('busy'), TimeoutError('timeout')])
@pytest.mark.parametrize('operation', ['themes.list', 'themes.asset'])
def test_transient_refresh_keeps_last_good_assets(failure, operation, caplog):
    gate, _ = make_gate()
    assert gate.appearance()['theme'] == 'custom-theme'
    original = gate.apid
    def failing(op, params):
        if op == operation:
            raise failure
        return original(op, params)
    gate.apid = failing
    gate._appearance_until = 0
    with caplog.at_level(logging.WARNING):
        assert b'data-theme="custom-theme"' in gate.page()
        status, _, raw = gate.handle('GET', '/theme/tokens.css', headers(), b'')
    assert status == 200 and raw.startswith(b'.bm')
    assert len(caplog.records) == 1 and 'last' in caplog.text


def test_broken_catalog_after_good_load_clears_assets(caplog):
    gate, _ = make_gate()
    gate.appearance()
    original = gate.apid
    gate.apid = lambda op, params: ({'themes': [{'id': 'custom-theme', 'error': 'broken'}]}
                                  if op == 'themes.list' else original(op, params))
    gate._appearance_until = 0
    assert b'data-theme="graphite"' in gate.page()
    assert gate.handle('GET', '/theme/tokens.css', headers(), b'')[0] == 404
    assert 'default' in caplog.text


def test_transient_failure_does_not_reuse_another_selection():
    gate, _ = make_gate()
    gate.appearance()
    def apid(op, params):
        if op == 'appearance.get':
            return {'theme': 'other-theme', 'mode': 'dark'}
        raise OSError('offline')
    gate.apid = apid
    gate._appearance_until = 0
    assert gate.appearance()['theme'] == 'graphite'
    assert not gate._theme_assets


@pytest.mark.parametrize('fault', ['size', 'mime', 'sha', 'status'])
def test_gate_client_contract_failure_is_permanent(monkeypatch, fault):
    import hashlib
    import io
    from gate import client
    class Response(io.BytesIO):
        status = 404 if fault == 'status' else 200
        def getheader(self, key):
            if key == 'Content-Type':
                return 'text/html' if fault == 'mime' else 'text/css'
            return '"' + ('0' * 64 if fault == 'sha' else hashlib.sha256(b'asset').hexdigest()) + '"'
    class Connection:
        def __init__(self, path): pass
        def request(self, *args): pass
        def getresponse(self): return Response(b'x' * (1024 * 1024 + 1) if fault == 'size' else b'asset')
        def close(self): pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    with pytest.raises(ValueError):
        client.Apid('unused').theme_asset('custom-theme', 'tokens.css')


@pytest.mark.parametrize('failure', [OSError('offline'), UpstreamBusy('busy'), TimeoutError('timeout')])
def test_cold_theme_failure_keeps_login_and_session_auth(failure, caplog):
    from gate.security import SESSION_COOKIE
    gate, _ = make_gate()
    original = gate.apid
    def apid(op, params):
        if op == 'themes.list':
            raise failure
        if op == 'login.complete':
            return {'code': 'login-code'}
        if op == 'session.check':
            return {'plugin': 'dashboard'}
        return original(op, params)
    gate.apid = apid
    gate.hosts = {'ui.example.com': 'dashboard'}
    assert b'data-theme="graphite"' in gate.handle('GET', '/login', headers(), b'')[2]
    assert len(caplog.records) == 1 and 'default' in caplog.text
    assert gate.handle('POST', '/api/login.complete', headers(csrf=True), b'{}')[0] == 200
    status, response, _ = gate.handle('GET', '/forward-auth', {
        **headers('ui.example.com'), 'Cookie': SESSION_COOKIE + '=' + 's' * 43}, b'')
    assert status == 200 and response['X-Boxmunge-Session-Proof']


@pytest.mark.parametrize('reason', ['size', 'sha256', 'type'])
def test_asset_contract_failure_after_good_load_uses_default(reason, caplog):
    gate, _ = make_gate()
    gate.appearance()
    original = gate.apid
    def apid(op, params):
        if op == 'themes.asset':
            raise ValueError('invalid asset ' + reason)
        return original(op, params)
    gate.apid = apid
    gate._appearance_until = 0
    assert b'data-theme="graphite"' in gate.page()
    assert not gate._theme_assets and 'default' in caplog.text
