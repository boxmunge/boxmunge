# SPDX-License-Identifier: Apache-2.0
"""Status screen requests admit only canonical read paths and never mint proofs."""
from email.message import Message

import pytest

from gate.app import Gate
from boxmunge.ui_caddy import generate

TOKEN = 'a'*64
SECRET = 's'*43
EXPIRES = '2030-06-17T12:34:56Z'


def setup_gate(response=None):
    calls = []
    def apid(operation, params):
        calls.append(operation)
        if operation == 'session.check':
            return {'plugin': 'dashboard'}
        if isinstance(response, Exception):
            raise response
        return response if response is not None else {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': EXPIRES}
    return Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g'*32, TOKEN), calls


def headers(uri='/wall/', method='GET', owner=False):
    from gate.security import wall_cookie
    screen = wall_cookie(b'g'*32, 'ui.example.com', SECRET).split(';', 1)[0]
    values = Message()
    for key, value in [('Host', 'ui.example.com'), ('X-Gate-Proxy', TOKEN),
                       ('Cookie', screen + ('; __Host-boxmunge-session='+SECRET if owner else '')),
                       ('X-Forwarded-Uri', uri), ('X-Forwarded-Method', method)]:
        if value is not None:
            values[key] = value
    return values


@pytest.mark.parametrize('uri', ['/wall/', '/favicon.ico', '/wall/main.js', '/wall/style.css', '/wall/themes.json',
                                 '/wall/panels/stat.js', '/wall/fonts/geist.woff2', '/wall/icons/box.svg',
                                 '/wall/tex/noise.svg', '/wall/theme/custom.css', '/wall/theme/fonts/f12.woff2',
                                 '/wall/theme/tex/t0.webp', '/api/wall/layout', '/api/wall/panel/cpu-1'])
@pytest.mark.parametrize('method', ['GET', 'HEAD'])
def test_allowed_paths_no_proof(uri, method):
    gate, calls = setup_gate()
    status, result, _ = gate.handle('GET', '/forward-auth', headers(uri, method), b'')
    assert status == 200
    assert result == {'X-Boxmunge-Wall': 'office', 'X-Boxmunge-Wall-Expires': EXPIRES}
    assert calls == ['wall.check']


@pytest.mark.parametrize('uri', ['/wall/%2ejs', '/wall/Main.js', '//wall/main.js', '/wall/../main.js',
                                 '/api/wall/panel/cpu?q=x', '/wall/a.js?v=1', '/wall/a;js', '/wall/a\\b.js',
                                 '/api/actions', '/api/security/sessions', '/api/layouts', '/wall/a.html', '/api/wall/panel/1bad'])
def test_noncanonical_and_other_routes_refused(uri):
    gate, _ = setup_gate()
    assert gate.handle('GET', '/forward-auth', headers(uri), b'')[0] == 403


@pytest.mark.parametrize('missing', ['X-Forwarded-Uri', 'X-Forwarded-Method'])
def test_missing_or_repeated_headers_refused(missing):
    gate, _ = setup_gate()
    h = headers()
    del h[missing]
    assert gate.handle('GET', '/forward-auth', h, b'')[0] == 403
    h = headers()
    h[missing] = h[missing]
    assert gate.handle('GET', '/forward-auth', h, b'')[0] == 403


@pytest.mark.parametrize('method', ['POST', 'PUT', 'DELETE', 'get', ''])
def test_wrong_methods_refused(method):
    gate, _ = setup_gate()
    assert gate.handle('GET', '/forward-auth', headers(method=method), b'')[0] == 403


def test_owner_cookie_takes_precedence_and_root_redirects():
    gate, calls = setup_gate()
    # Owner POST retains the existing origin requirement.
    h = headers('/api/actions', 'POST', owner=True)
    h['Origin'] = 'https://ui.example.com'
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 200 and 'X-Boxmunge-Session-Proof' in response
    assert 'X-Boxmunge-Wall' not in response and 'X-Boxmunge-Wall-Expires' not in response
    assert calls == ['session.check']
    status, response, _ = gate.handle('GET', '/forward-auth', headers('/'), b'')
    assert status == 303 and response['Location'] == '/wall/'


@pytest.mark.parametrize('response', [None, {}, {'layout': 'bad@project', 'project': None, 'plugin': 'dashboard', 'expires': EXPIRES},
                                      {'layout': 'office', 'project': None, 'plugin': 'other', 'expires': EXPIRES}, OSError('offline')])
def test_unexpected_apid_fails_closed(response):
    gate, _ = setup_gate(response={} if response is None else response)
    assert gate.handle('GET', '/forward-auth', headers(), b'')[0] == 503


def test_ended_clears_cookie_without_login_redirect():
    gate, _ = setup_gate(ValueError('ended'))
    status, response, body = gate.handle('GET', '/forward-auth', headers(), b'')
    assert status == 401 and 'Max-Age=0' in response['Set-Cookie']
    assert b'This status screen was turned off by the owner.' in body and 'Location' not in response


def test_exchange_pairs_alongside_an_owner_session():
    gate, calls = setup_gate({'session': SECRET})
    status, response, body = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', headers(), b'')
    assert status == 200 and b'/__boxmunge/wall/session.js' in body
    assert 'Location' not in response
    assert '__Host-boxmunge-wall=' in response['Set-Cookie'] and 'Max-Age=34560000' in response['Set-Cookie']
    # Signed in as the owner too: pairing succeeds, and the owner session is neither read nor changed.
    status, response, body = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', headers(owner=True), b'')
    assert status == 200 and b'/__boxmunge/wall/session.js' in body
    assert response['Set-Cookie'].startswith('__Host-boxmunge-wall=') and 'boxmunge-session' not in response['Set-Cookie']
    assert calls == ['wall.exchange', 'wall.exchange']


SCREEN_ROUTES = ['/wall/', '/wall/main.js', '/wall/theme/custom.css', '/api/wall/layout', '/api/wall/panel/cpu-1']


@pytest.mark.parametrize('uri', SCREEN_ROUTES)
def test_both_cookies_screen_routes_act_as_the_screen_only(uri):
    gate, calls = setup_gate()
    status, response, _ = gate.handle('GET', '/forward-auth', headers(uri, owner=True), b'')
    assert status == 200 and response == {'X-Boxmunge-Wall': 'office', 'X-Boxmunge-Wall-Expires': EXPIRES}
    assert calls == ['wall.check'], 'the owner session is never checked on a screen route'


@pytest.mark.parametrize('uri', ['/wall/../api/actions', '/wall/a.js?v=1', '/api/wall/panel/1bad', '/wall/editor.js'])
def test_both_cookies_bad_screen_routes_are_refused_not_owner(uri):
    gate, calls = setup_gate()
    status, response, _ = gate.handle('GET', '/forward-auth', headers(uri, owner=True), b'')
    assert status == 403 and 'X-Boxmunge-Session-Proof' not in response and calls == []


@pytest.mark.parametrize('uri', SCREEN_ROUTES)
def test_owner_alone_gets_no_screen_route(uri):
    gate, calls = setup_gate()
    h = headers(uri)
    h.replace_header('Cookie', '__Host-boxmunge-session='+SECRET)
    status, response, body = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 403 and response == {} and b'pairing link' in body and calls == []


def test_repeated_forwarded_uri_naming_a_screen_route_never_uses_the_owner():
    gate, calls = setup_gate()
    h = headers('/api/actions', owner=True)
    h['X-Forwarded-Uri'] = '/api/wall/layout'
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 403 and 'X-Boxmunge-Session-Proof' not in response and calls == []


@pytest.mark.parametrize('uri,method', [('/', 'GET'), ('/favicon.ico', 'GET'), ('/api/actions', 'POST'),
                                        ('/api/layouts', 'GET'), ('/index.html', 'GET')])
def test_both_cookies_dashboard_routes_act_as_the_owner_only(uri, method):
    gate, calls = setup_gate()
    h = headers(uri, method, owner=True)
    h['Origin'] = 'https://ui.example.com'
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 200 and set(response) == {'X-Boxmunge-Session-Proof'}
    assert calls == ['session.check'], 'the screen cookie is never checked on a dashboard route'


def test_caddy_strips_spoofs_before_auth_and_copies_mode():
    text = generate('auth.example.com', {'ui.example.com': 'dashboard'}, TOKEN, {})
    for header in ['X-Boxmunge-Wall', 'X-Boxmunge-Wall-Expires', 'X-Forwarded-Uri', 'X-Forwarded-Method']:
        assert text.index('request_header -'+header) < text.index('forward_auth')
    assert 'copy_headers X-Boxmunge-Session-Proof X-Boxmunge-Wall X-Boxmunge-Wall-Expires' in text


def test_forwarded_project_binding_is_server_owned():
    gate, _ = setup_gate({'layout': 'office', 'project': 'shop', 'plugin': 'dashboard', 'expires': EXPIRES})
    assert gate.handle('GET', '/forward-auth', headers(), b'')[1] == {'X-Boxmunge-Wall': 'office@shop', 'X-Boxmunge-Wall-Expires': EXPIRES}


def test_route_table_is_the_gate_and_test_source():
    from gate.wall_paths import WALL_FILE_TABLE, WALL_PATTERNS, wall_path_allowed
    examples = [path.replace('{name}', 'custom').replace('{index}', '12').replace('{raster}', 'webp').replace('{panel}', 'cpu-1')
                for path in WALL_FILE_TABLE]
    assert len(WALL_PATTERNS) == len(WALL_FILE_TABLE)
    for pattern, path in zip(WALL_PATTERNS, examples):
        assert pattern.fullmatch(path)
    assert all(wall_path_allowed(path) for path in examples)
    assert all(not wall_path_allowed(path) for path in ['/wall/a.js?', '/wall/a.js#x', '/wall/a b.js', '/wall/café.js'])



@pytest.mark.parametrize('raw', [b'{', b'[]', b'{"ok":true}', b'{"ok":false,"error":[]}'])
def test_malformed_apid_wire_response_is_unavailable(monkeypatch, raw):
    from gate import client
    class Response:
        status = 200
        def read(self, _):
            return raw
    class Connection:
        def __init__(self, _):
            pass
        def request(self, *_args, **_kwargs):
            pass
        def getresponse(self):
            return Response()
        def close(self):
            pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}},
                client.Apid('/unused'), b'g'*32, TOKEN)
    assert gate.handle('GET', '/forward-auth', headers(), b'')[0] == 503


def test_owner_signin_leaves_screen_cookie():
    gate, _ = setup_gate({'session': SECRET})
    h = headers()
    del h['Cookie']
    h['Cookie'] = '__Host-boxmunge-wall='+SECRET+'; __Host-boxmunge-login-nonce='+SECRET
    status, response, _ = gate.handle('GET', '/__boxmunge/session?code=login', h, b'')
    assert status == 200
    assert not any(c.startswith('__Host-boxmunge-wall=') for c in response['Set-Cookie'])


@pytest.mark.parametrize('uri', ['/__boxmunge/wall/leave', '/__boxmunge/wall/footer'])
def test_no_cookie_clearing_get_or_footer_route(uri):
    from gate.security import wall_path_allowed
    gate, calls = setup_gate()
    assert not wall_path_allowed(uri)
    status, response, _ = gate.handle('GET', uri, headers(uri), b'')
    assert status == 404 and 'Set-Cookie' not in response and not calls


def test_screen_pages_shown_on_the_display_have_nothing_to_click():
    from gate.security import wall_ended
    gate, _ = setup_gate(ValueError('used'))
    pages = [wall_ended()[2], wall_ended(heading='This status screen is not valid.')[2],
             gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', headers(), b'')[2]]
    for body in pages:
        assert b'<a' not in body and b'owner' in body
    assert b'Ask the owner to create a new status screen from the dashboard.' in pages[0]
    assert pages[2].count(b'Ask the owner') == 1


def test_pairing_script_navigates_to_the_screen():
    gate, _ = setup_gate()
    status, _, body = gate.handle('GET', '/__boxmunge/wall/session.js', headers(), b'')
    assert status == 200 and b'location.replace("/wall/")' in body


def test_unshipped_screen_assets_are_refused():
    from gate.security import wall_path_allowed
    for path in ['/wall/editor.js', '/wall/session.js', '/wall/panels/action.js', '/wall/fonts/unshipped.woff2']:
        assert not wall_path_allowed(path)


def test_screen_cookie_outlives_server_extensions():
    gate, _ = setup_gate({'session': SECRET})
    _, response, _ = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', headers(), b'')
    assert 'Max-Age=34560000' in response['Set-Cookie']


def test_invalid_owner_cookie_with_screen_cookie_uses_screen_mode():
    calls = []
    def apid(operation, params):
        calls.append(operation)
        if operation == 'session.check':
            raise ValueError('Owner session ended')
        return {'plugin': 'dashboard', 'layout': 'office', 'project': None, 'expires': EXPIRES}
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g'*32, TOKEN)
    status, response, _ = gate.handle('GET', '/forward-auth', headers(owner=True), b'')
    assert status == 200 and response == {'X-Boxmunge-Wall': 'office', 'X-Boxmunge-Wall-Expires': EXPIRES}
    assert calls == ['wall.check'], 'screen routes never consult the owner session'
    # Outside screen routes an ended owner session still falls back to the screen.
    status, response, _ = gate.handle('GET', '/forward-auth', headers('/', owner=True), b'')
    assert status == 303 and response['Location'] == '/wall/'
    assert calls == ['wall.check', 'session.check']  # the screen check is reused from the cache


@pytest.mark.parametrize('fields', [
    {'layout': 'office', 'project': None, 'plugin': 'dashboard'},
    {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': EXPIRES, 'extra': True},
])
def test_check_requires_exactly_four_fields(fields):
    gate, _ = setup_gate(fields)
    status, response, _ = gate.handle('GET', '/forward-auth', headers(), b'')
    assert status == 503 and not response


@pytest.mark.parametrize('expires', [None, 2000000000, True, '', '2030-06-17',
    '2030-06-17T12:34:56', '2030-06-17T12:34:56+01:00', '2030-02-30T12:34:56Z',
    '2030-06-17T24:34:56Z', '2030-06-17T12:34:56Z\r\nInjected: true'])
def test_malformed_expiry_fails_closed(expires):
    gate, _ = setup_gate({'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': expires})
    status, response, _ = gate.handle('GET', '/forward-auth', headers(), b'')
    assert status == 503 and not response


def test_expiry_and_binding_come_only_from_apid():
    gate, _ = setup_gate()
    h = headers()
    for name in ['X-Boxmunge-Wall', 'X-Boxmunge-Wall-Expires']:
        h[name] = 'spoofed'
        h[name] = 'second-spoof'
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 200
    assert response == {'X-Boxmunge-Wall': 'office', 'X-Boxmunge-Wall-Expires': EXPIRES}
