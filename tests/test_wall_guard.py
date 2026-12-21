# SPDX-License-Identifier: Apache-2.0
"""The screen boundary runs before any owner handler or upstream call."""
import ast
import io
import re
from email.message import Message
from pathlib import Path

import pytest

from plugins import dev_server, routes, server

ROOT = Path(__file__).resolve().parents[1]
REFUSAL = b'This status screen cannot do that.'


def route_examples(pattern):
    """Choose one identifier, keeping every branch and optional route suffix."""
    from re import _parser

    def expand(items):
        values = ['']
        for operation, value in items:
            kind = str(operation)
            if kind == 'LITERAL':
                parts = [chr(value)]
            elif kind == 'IN':
                choice, argument = value[0]
                assert str(choice) in ('LITERAL', 'RANGE'), (choice, argument)
                parts = [chr(argument if str(choice) == 'LITERAL' else argument[0])]
            elif kind == 'SUBPATTERN':
                parts = expand(value[-1])
            elif kind == 'BRANCH':
                parts = [part for branch in value[1] for part in expand(branch)]
            elif kind in ('MAX_REPEAT', 'MIN_REPEAT'):
                minimum, maximum, child = value
                parts = [part * max(minimum, 1) for part in expand(child)] if maximum else []
                if minimum == 0:
                    parts.insert(0, '')
            else:
                raise AssertionError(f'Add route example support for {kind}: {pattern}')
            values = [prefix + part for prefix in values for part in parts]
            assert len(values) < 256, pattern
        return values

    result = expand(_parser.parse(pattern))
    assert all(re.fullmatch(pattern, sample) for sample in result), (pattern, result)
    return result


def owner_routes():
    paths = set(routes.ROUTES) | routes.POST_ROUTES
    for name in ('routes', 'dev_server', 'server', 'layout_store', 'theme_relay',
                 'local_session', 'dev_preview'):
        tree = ast.parse((ROOT / 'plugins' / (name + '.py')).read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            value = node.value
            if value.startswith('/api') and re.fullmatch(r'/[a-z0-9/_-]+', value):
                paths.add(value)
            if value.startswith('/api') and '(' in value:
                paths.update(route_examples(value))
    return sorted(path for path in paths if not path.startswith('/api/wall'))


OWNER_ROUTES = owner_routes()


def make_handler(path, method='GET', *, production=True, screen=True):
    # Both adapters install this same Handler; no TCP listener is constructed.
    cls = server.PluginServer if production else dev_server.DevServer
    adapter = object.__new__(cls)
    adapter.host, adapter.origin = 'dashboard.example', 'https://dashboard.example'
    adapter.production, adapter.fixture_controls = production, not production
    adapter.assets = ROOT / 'plugins' / 'dashboard-starter'
    adapter.budget = dev_server.Budget()
    h = object.__new__(dev_server.Handler)
    h.server, h.path, h.command = adapter, path, method
    h.headers = Message()
    for key, value in {'Host': adapter.host, 'Origin': adapter.origin,
                       'Content-Type': 'application/json', 'Content-Length': '2'}.items():
        h.headers[key] = value
    if screen:
        h.headers['X-Boxmunge-Wall'] = 'office'
    h.rfile, h.wfile = io.BytesIO(b'{}'), io.BytesIO()
    h.statuses, h.response_headers = [], []
    h.send_response = h.statuses.append
    h.send_header = lambda key, value: h.response_headers.append((key, value))
    h.end_headers = lambda: None
    return h


@pytest.mark.parametrize('headers,expected', [({}, False), ({'X-Boxmunge-Wall-Expires': ''}, False),
    ({'X-Boxmunge-Wall': ''}, True), ({'x-boxmunge-wall': 'office'}, True),
    ({'X-BOXMUNGE-WALL': 'office'}, True)])
def test_screen_header_presence_is_case_insensitive(headers, expected):
    from plugins.wall_guard import screen_request
    assert screen_request(headers) is expected


def test_empty_and_repeated_http_header_still_enter_screen_mode():
    from plugins.wall_guard import screen_request
    headers = Message()
    headers['X-Boxmunge-Wall'] = ''
    headers['X-Boxmunge-Wall'] = 'office'
    assert screen_request(headers)


def forbidden(*args, **kwargs):
    pytest.fail('A screen request reached an owner handler or an upstream call')


@pytest.mark.parametrize('production', [False, True], ids=['preview', 'installed'])
@pytest.mark.parametrize('method', ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'])
@pytest.mark.parametrize('path', OWNER_ROUTES)
def test_every_owner_api_route_refuses_before_any_handler(monkeypatch, production, method, path):
    h = make_handler(path, method, production=production)
    for name in ('_local_session', '_layout_mutation', '_request_api', '_relay', '_asset', '_stream'):
        monkeypatch.setattr(h, name, forbidden)
    monkeypatch.setattr(dev_server, 'layout_route', forbidden)
    monkeypatch.setattr(dev_server, 'theme_route', forbidden)
    getattr(h, 'do_' + method)()
    assert h.statuses == [403]
    assert h.wfile.getvalue() == (b'' if method == 'HEAD' else REFUSAL)
    assert dict(h.response_headers)['Content-Type'].startswith('text/plain')


@pytest.mark.parametrize('path', ['/editor.js', '/editor.css', '/layouts/office.json',
                                  '/__boxmunge/csrf', '/__boxmunge/logout', '/api/new-owner-route'])
def test_owner_assets_sessions_and_future_api_routes_are_closed(path):
    h = make_handler(path)
    h._asset = h._local_session = forbidden
    h.do_GET()
    assert h.statuses == [403] and h.wfile.getvalue() == REFUSAL


@pytest.mark.parametrize('path', ['/api/wall/layout', '/api/wall/panel/cpu', '/wall/', '/'])
@pytest.mark.parametrize('method', ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE', 'CONNECT'])
def test_screen_routes_refuse_writes(path, method):
    h = make_handler(path, method)
    h._local_session = h._layout_mutation = forbidden
    getattr(h, 'do_' + method)()
    assert h.statuses == [403] and h.wfile.getvalue() == REFUSAL


@pytest.mark.parametrize('path', ['/api', '/api/wall', '/api/wall/layout?x=1',
    '/api/wall/layout?', '/api/wall/panel/cpu?source=security.project',
    '/api/wall/panel/CPU', '/api/wall/panel/../layout', '/api/wall/panel/a%2fb'])
def test_screen_api_paths_require_the_exact_allowlist(path):
    from plugins.wall_guard import refuse_non_screen
    assert refuse_non_screen(path, 'GET')[0] == 403


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path', ['/api/wall/layout', '/api/wall/panel/cpu', '/wall/',
                                  '/wall/main.js', '/wall/theme/fonts/f0.woff2'])
def test_shared_table_screen_paths_pass_guard(path, method):
    from plugins.wall_guard import refuse_non_screen
    assert refuse_non_screen(path, method) is None


@pytest.mark.parametrize('path', ['/wall/editor.js', '/wall/appearance.js', '/wall/panels/'])
def test_unknown_wall_files_are_not_owner_assets(path):
    h = make_handler(path)
    h._asset = forbidden
    h.do_GET()
    assert h.statuses == [404]


def test_arbitrary_http_method_is_guarded_during_parse():
    h = make_handler('/api/wall/layout', 'BREW')
    h.requestline = ''
    h.raw_requestline = b'BREW /api/wall/layout HTTP/1.1\r\n'
    h.rfile = io.BytesIO(b'Host: dashboard.example\r\nX-Boxmunge-Wall: office\r\n\r\n')
    assert h.parse_request() is False
    assert h.statuses == [403] and h.wfile.getvalue() == REFUSAL


@pytest.mark.parametrize('screen,connect', [(True, 'connect-src https://dashboard.example/api/wall/;'),
                                            (False, "connect-src 'self';")])
def test_screen_pages_may_fetch_only_the_screen_api(screen, connect):
    # A browser signed in as the owner too must not send owner requests from a screen page.
    h = make_handler('/wall/', screen=screen)
    h._send(200, b'<!doctype html>', 'text/html; charset=utf-8')
    sent = dict(h.response_headers)
    assert connect in sent['Content-Security-Policy'] and "script-src 'self';" in sent['Content-Security-Policy']
    # No opener relation between a screen page and an owner window.
    assert sent.get('Cross-Origin-Opener-Policy') == ('same-origin' if screen else None)
