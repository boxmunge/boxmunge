# SPDX-License-Identifier: Apache-2.0
"""Status screen follow-up contracts, exercised without listeners."""
from concurrent.futures import ThreadPoolExecutor
import io
import json
import threading

import pytest

from plugins import dev_server, wall_api, wall_assets
from plugins.routes import POST_ROUTES, post_route
from tests.test_wall_api import HEADERS, Reader, document, decoded
from tests.test_wall_assets import source
from tests.test_wall_guard import make_handler


def test_layout_omits_panel_source(reader):
    value = decoded(wall_api.serve('/api/wall/layout', '', HEADERS, reader))
    assert 'source' not in value['layout']['document']['panels'][0]


@pytest.fixture
def reader(tmp_path):
    result = Reader(tmp_path)
    result.save(document())
    return result


@pytest.mark.parametrize('name', ['graphite', 'fathom', 'sodium', 'phosphor'])
def test_builtin_theme_has_no_generated_stylesheet(name):
    from plugins.wall_theme import ThemeSource
    def forbidden(path):
        pytest.fail('Built-in themes have no upstream assets')
    assert wall_assets.serve('/wall/theme/' + name + '.css', {}, ThemeSource(name, forbidden))[0] == 404


def test_cold_theme_compilation_is_reused_for_binary_assets():
    theme, calls = source()
    for _ in range(5):
        for path in ['/wall/theme/custom.css', '/wall/theme/fonts/f0.woff2', '/wall/theme/tex/t0.webp']:
            assert wall_assets.serve(path, {}, theme)[0] == 200
    assert len([path for path in calls if path.endswith('.css')]) == 3


@pytest.mark.parametrize('production', [False, True])
def test_list_route_relays_fresh_gate_proof_without_approval(production):
    assert '/api/status-screens' in POST_ROUTES
    assert post_route('/api/status-screens', {}, fixture=False) == ('/v1/actions/walls.list', {'params': {}})
    h = make_handler('/api/status-screens', 'POST', production=production, screen=False)
    h.rfile = io.BytesIO(b'{}')
    h.headers.replace_header('Content-Length', '2')
    h.headers['X-Boxmunge-Session-Proof'] = 'fresh.proof'
    calls = []
    h._request_api = lambda *args, **kw: calls.append((args, kw)) or (200, {'ok': True, 'data': {'walls': [], 'support': 'unset'}})
    h.do_POST()
    assert h.statuses == [200]
    assert calls == [(('POST', '/v1/actions/walls.list'), {'document': {'params': {}}, 'lane': 'control', 'proof': 'fresh.proof'})]
    for body in [{'approval_id': 'x'}, {'params': {}}, {'session_proof': 'client'}]:
        with pytest.raises(ValueError):
            post_route('/api/status-screens', body, fixture=False)


def test_screen_lane_cannot_consume_owner_backlog():
    budget = dev_server.Budget()
    with budget.lane('wall'):
        assert all(budget.backlog.acquire(False) for _ in range(dev_server.READ_BACKLOG))
        assert budget.lanes['read'].acquire(False)
        assert not budget.lanes['wall'].acquire(False)


def test_identical_panels_coalesce_and_cache_only_safe_successes(reader):
    budget = dev_server.Budget()
    reader.cache = budget.wall_cache
    original = reader.__class__.__call__
    entered, release = threading.Event(), threading.Event()
    class SlowReader(Reader):
        def __call__(self, *args):
            entered.set()
            assert release.wait(3)
            return original(self, *args)
    reader.__class__ = SlowReader
    waiting = dev_server.WALL_FOLLOWERS + 1  # one leader plus as many followers as the cap admits
    with ThreadPoolExecutor(max_workers=waiting) as pool:
        futures = [pool.submit(wall_api.serve, '/api/wall/panel/cpu', '', HEADERS, reader) for _ in range(waiting)]
        assert entered.wait(3)
        release.set()
        results = [decoded(f.result()) for f in futures]
    assert results == [{'rows': [{'count': 3}], 'omitted_fields': 0, 'notice': ''}] * waiting
    assert len(reader.calls) == 1
    decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))
    assert len(reader.calls) == 1
    reader.cache.clock = lambda: 10**12
    decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))
    assert len(reader.calls) == 2
    reader.cache.clear()
    reader.response = (503, {'ok': False})
    for _ in range(2):
        decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader), 503)
    assert len(reader.calls) == 4
    reader.response = (200, {'ok': True, 'data': {'json': '{"count":9,"secret":"hidden"}'}})
    assert decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))['rows'] == [{'count': 9}]
    assert 'hidden' not in json.dumps(results)


@pytest.mark.parametrize('production', [False, True])
def test_builtin_theme_404_needs_no_upstream_read(production):
    h = make_handler('/wall/theme/graphite.css', production=production)
    h._request_api = lambda *args, **kwargs: pytest.fail('No generated built-in stylesheet exists')
    h.do_GET()
    assert h.statuses == [404]


@pytest.mark.parametrize('production', [False, True])
def test_owner_read_succeeds_while_screen_lane_and_queue_are_full(monkeypatch, production):
    h = make_handler('/api/status', production=production, screen=False)
    budget = h.server.budget
    full, release = threading.Event(), threading.Event()
    semaphore, lock, attempts = budget.lanes['wall'], threading.Lock(), []
    class TrackedLane:
        def acquire(self, **kwargs):
            with lock:
                attempts.append(1)
                if len(attempts) == dev_server.WALL_BACKLOG:
                    full.set()
            return semaphore.acquire(**kwargs)
        def release(self):
            semaphore.release()
    budget.lanes['wall'] = TrackedLane()
    def screen():
        with budget.lane('wall'):
            assert release.wait(3)
    h.server.api_socket = 'unused'
    monkeypatch.setattr(dev_server, 'relay_api', lambda *args, **kw: (200, {'ok': True, 'data': {'projects': []}}))
    with ThreadPoolExecutor(max_workers=dev_server.WALL_BACKLOG) as pool:
        futures = [pool.submit(screen) for _ in range(dev_server.WALL_BACKLOG)]
        try:
            assert full.wait(3)
            with pytest.raises(dev_server.Busy):
                with budget.lane('wall'):
                    pytest.fail('The bounded queue is full')
            assert h._request_api('POST', '/v1/actions/status.get', {}, lane='read')[0] == 200
        finally:
            release.set()
        for future in futures:
            future.result()


def test_theme_cache_shared_across_requests_and_invalidated_by_etags():
    from plugins.wall_theme import ThemeSource
    budget = dev_server.Budget()
    now = [0]
    budget.theme_cache.clock = budget.theme_compiled.clock = lambda: now[0]
    reads, revision = [], [1]
    def read(target):
        reads.append(target)
        raw = f'.bm{{--revision:{revision[0]}}}'.encode() if target.endswith('tokens.css') else b''
        return raw, 'text/css', f'"{target}-{revision[0]}"'
    def css(name='custom'):
        return ThemeSource(name, read, budget.theme_cache, budget.theme_compiled).asset('/wall/theme/' + name + '.css')[0]
    assert b'--revision:1' in css()
    assert css() == css()
    assert len(reads) == 3
    revision[0] = 2
    now[0] = 59
    assert b'--revision:1' in css()
    now[0] = 61
    assert b'--revision:2' in css()
    assert len(reads) == 6
    assert any('custom' in key and '2' in str(key) for key in budget.theme_compiled.values)
    css('another')
    assert len(reads) == 9


def test_cached_projection_cannot_cross_binding_or_revision(reader):
    reader.cache = dev_server.Budget().wall_cache
    for project in ['shop', 'other']:
        headers = {**HEADERS, 'X-Boxmunge-Wall': 'office@' + project}
        decoded(wall_api.serve('/api/wall/panel/cpu', '', headers, reader))
    assert len(reader.calls) == 2
    reader.response = (200, {'ok': True, 'data': {'json': '{"count":4}'}})
    changed = document()
    changed['panels'][0]['params'] = {'changed': True}
    reader.save(changed)
    assert decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))['rows'] == [{'count': 4}]
    assert len(reader.calls) == 3
    changed['panels'][0]['source'] = {'box': 'security.summary'}
    changed['panels'][0]['params'] = {}
    reader.save(changed)
    decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader), 403)
    assert len(reader.calls) == 3


def test_failed_projection_does_not_cache_raw_read(reader):
    reader.cache = dev_server.Budget().wall_cache
    reader.response = (200, {'ok': True, 'data': {'json': '{invalid private output'}})
    decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader), 503)
    assert not reader.cache.values
    reader.response = (200, {'ok': True, 'data': {'json': '{"count":8}'}})
    assert decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))['rows'] == [{'count': 8}]
    assert len(reader.calls) == 2
