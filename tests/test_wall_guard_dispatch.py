# SPDX-License-Identifier: Apache-2.0
"""Screen dispatch preserves serving responses and never falls through to owner routes."""
import io
from types import SimpleNamespace

import pytest

from plugins.wall_cache import Cache
from plugins import wall_guard
from tests.test_wall_guard import forbidden, make_handler


@pytest.fixture
def serving(monkeypatch):
    calls = []
    asset_response = [None]
    api_response = [None]

    def assets(path, headers, theme):
        calls.append(('assets', path, headers, theme))
        return asset_response[0]

    def api(path, query, headers, reader):
        calls.append(('api', path, query, headers, reader))
        return api_response[0]

    modules = {'wall_assets': SimpleNamespace(serve=assets), 'wall_api': SimpleNamespace(serve=api)}
    original = wall_guard.import_module
    monkeypatch.setattr(wall_guard, 'import_module',
                        lambda name: modules[name.removeprefix('plugins.')] if name.removeprefix('plugins.') in modules else original(name))
    return calls, asset_response, api_response


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('method', ['GET', 'HEAD'])
def test_asset_then_api_dispatch_order(serving, production, method):
    calls, _, api = serving
    api[0] = (200, [('Content-Type', 'application/json')], b'{"ok":true}')
    h = make_handler('/api/wall/panel/cpu', method, production=production)
    h._owner_GET = forbidden
    getattr(h, 'do_' + method)()
    assert [call[0] for call in calls] == ['assets', 'api']
    assert calls[1][1:4] == ('/api/wall/panel/cpu', '', h.headers)
    assert callable(calls[1][4])
    assert h.statuses == [200]
    assert h.wfile.getvalue() == (b'' if method == 'HEAD' else b'{"ok":true}')


@pytest.mark.parametrize('status', [200, 304])
def test_assets_short_circuit_api_and_preserve_cache_headers(serving, status):
    calls, assets, _ = serving
    assets[0] = (status, [('Content-Type', 'text/css'), ('Cache-Control', 'no-cache'),
                          ('ETag', '"revision"')], b'css' if status == 200 else b'')
    h = make_handler('/wall/style.css')
    h.do_GET()
    assert [call[0] for call in calls] == ['assets']
    assert h.statuses == [status]
    assert h.response_headers.count(('Cache-Control', 'no-cache')) == 1
    assert not any(value == 'no-store' for _, value in h.response_headers)
    assert dict(h.response_headers)['ETag'] == '"revision"'


def test_root_redirect_is_served_by_assets(serving):
    calls, assets, _ = serving
    assets[0] = (303, [('Location', '/wall/'), ('Cache-Control', 'no-cache')], b'')
    h = make_handler('/')
    h._owner_GET = forbidden
    h.do_GET()
    assert h.statuses == [303] and dict(h.response_headers)['Location'] == '/wall/'
    assert [call[0] for call in calls] == ['assets']


def test_unhandled_screen_route_cannot_fall_through(serving):
    h = make_handler('/api/wall/layout')
    h._owner_GET = forbidden
    h.do_GET()
    assert h.statuses == [404]


@pytest.mark.parametrize('missing', ['wall_assets', 'wall_api'])
def test_missing_run_module_has_a_clear_service_error(monkeypatch, serving, missing):
    original = wall_guard.import_module

    def load(name):
        if name == 'plugins.' + missing:
            raise ModuleNotFoundError(name, name=name)
        return original(name)

    monkeypatch.setattr(wall_guard, 'import_module', load)
    h = make_handler('/api/wall/layout')
    h.do_GET()
    assert h.statuses == [503]
    assert f'plugins/{missing}.py is missing'.encode() in h.wfile.getvalue()


def test_missing_transitive_dependency_is_not_disguised(monkeypatch):
    def load(name):
        raise ModuleNotFoundError('missing dependency', name='some_dependency')
    monkeypatch.setattr(wall_guard, 'import_module', load)
    with pytest.raises(ModuleNotFoundError, match='missing dependency'):
        wall_guard._serving_module('wall_assets')


def test_owner_requests_keep_their_existing_handler_without_wall_imports(monkeypatch):
    monkeypatch.setattr(wall_guard, 'import_module', forbidden)
    h = make_handler('/api/status', screen=False)
    calls = []
    h._owner_GET = lambda: calls.append('owner')
    h.do_GET()
    assert calls == ['owner']


def test_preview_screen_html_does_not_receive_fixture_controls(serving):
    _, assets, _ = serving
    assets[0] = (200, [('Content-Type', 'text/html')], b'<body>Status screen</body>')
    h = make_handler('/wall/', production=False)
    h.do_GET()
    assert h.wfile.getvalue() == b'<body>Status screen</body>'


def test_screen_api_keeps_the_origin_and_fetch_site_boundary(monkeypatch):
    monkeypatch.setattr(wall_guard, 'import_module', forbidden)
    h = make_handler('/api/wall/layout')
    h.headers['Sec-Fetch-Site'] = 'cross-site'
    h.do_GET()
    assert h.statuses == [403]


def test_screen_document_navigation_can_enter_from_another_site(serving):
    _, assets, _ = serving
    assets[0] = (200, [('Content-Type', 'text/html')], b'<body>Status screen</body>')
    h = make_handler('/wall/')
    h.headers['Sec-Fetch-Site'] = 'cross-site'
    h.headers['Sec-Fetch-Mode'] = 'navigate'
    h.headers['Sec-Fetch-Dest'] = 'document'
    h.do_GET()
    assert h.statuses == [200]


def test_api_reader_uses_read_lane_and_supplies_layout_locations(serving):
    calls, _, api = serving
    api[0] = (200, [], b'layout')
    h = make_handler('/api/wall/layout', production=False)
    observed = []
    h._request_api = lambda *args, **kwargs: observed.append((args, kwargs)) or (200, {'ok': True})
    h.do_GET()
    reader = calls[-1][-1]
    assert reader('POST', '/v1/actions/health.get', {}) == (200, {'ok': True})
    assert observed == [(('POST', '/v1/actions/health.get', {}), {'lane': 'wall'})]
    assert reader.assets == h.server.assets
    assert reader.overrides == h.server.assets / '.local-layouts'


def test_active_custom_theme_uses_bounded_read_lane_bytes(monkeypatch, serving):
    from plugins import dev_server
    calls, assets, _ = serving
    assets[0] = (200, [('Content-Type', 'text/css')], b'css')
    h = make_handler('/wall/theme/custom.css')
    observed = []
    h._request_api = lambda *args, **kwargs: (200, {'ok': True, 'data': {'theme': 'custom', 'mode': 'dark'}})
    from contextlib import contextmanager
    @contextmanager
    def lane(name):
        observed.append(name)
        yield
    h.server.budget = SimpleNamespace(lane=lane, theme_cache=Cache(ttl=60, limit=16), theme_compiled=Cache(ttl=60, limit=16))
    h.server.api_socket = 'unused'
    class Response(io.BytesIO):
        status = 200
        def getheader(self, key, default=None):
            return 'text/css'
    class Connection:
        def __init__(self, path): pass
        def request(self, *args): observed.append(args)
        def getresponse(self): return Response(b'.bm{}')
        def close(self): observed.append('closed')
    monkeypatch.setattr(dev_server, 'UnixConnection', Connection)
    h.do_GET()
    theme = calls[0][-1]
    assert theme.name == 'custom'
    assert theme.read('/v1/themes/custom/theme.css') == (b'.bm{}', 'text/css', 'text/css')
    assert observed == ['wall', ('GET', '/v1/themes/custom/theme.css'), 'closed']


def test_bad_theme_transport_returns_a_closed_service_error(monkeypatch):
    import http.client
    from contextlib import nullcontext
    from plugins import dev_server
    h = make_handler('/wall/theme/custom.css')
    h.server.budget = dev_server.Budget()
    h.server.api_socket = 'unused'
    h._request_api = lambda *args, **kwargs: (200, {'ok': True, 'data': {'theme': 'custom', 'mode': 'dark'}})
    closed = []
    class Connection:
        def __init__(self, path): pass
        def request(self, *args): raise http.client.BadStatusLine('invalid theme response')
        def close(self): closed.append(True)
    monkeypatch.setattr(dev_server, 'UnixConnection', Connection)
    h.do_GET()
    assert h.statuses == [503]
    assert closed == [True]
