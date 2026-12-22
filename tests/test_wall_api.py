# SPDX-License-Identifier: Apache-2.0
"""Bound status screen reads use the normal reader and return closed projections."""
from email.message import Message
import importlib
import json
from pathlib import Path

import pytest


HEADERS = {'X-Boxmunge-Wall': 'office@shop', 'X-Boxmunge-Wall-Expires': '2027-01-01T12:00:00Z'}


def document(source=None, kind='stat'):
    return {'format': 'boxmunge.layout/1', 'id': 'office', 'title': 'Office', 'scope': 'project',
            'grid': {'columns': 12, 'density': 'regular'},
            'ext': {'private': 'layout-secret'}, 'panels': [
                {'id': 'cpu', 'type': kind, 'title': 'CPU', 'at': {'x': 0, 'y': 0, 'w': 4, 'h': 2},
                 'source': source or {'app': '@scope', 'data': 'summary'},
                 'params': {'private': 'argument-secret'}, 'show': 'count',
                 'ext': {'private': 'panel-secret'}}]}


class Reader:
    """A permissive plugin grant must never expand the screen's read allowlist."""
    def __init__(self, tmp_path):
        self.assets = tmp_path / 'assets'
        self.overrides = tmp_path / 'overrides'
        (self.assets / 'layouts').mkdir(parents=True)
        self.overrides.mkdir()
        self.calls = []
        self.grant = {'observe': True, 'sensitive': ['logs', 'security'], 'manage': True}
        self.response = (200, {'ok': True, 'data': {'json': '{"count":3,"hidden":"secret"}', 'next_cursor': 'secret'}})
        self.appearance = (200, {'ok': True, 'data': {'theme': 'phosphor', 'mode': 'dark', 'private': 'secret'}})

    def save(self, value, *, override=False):
        path = self.overrides if override else self.assets / 'layouts'
        (path / (value['id'] + '.json')).write_text(json.dumps(value))

    def __call__(self, method, target, params=None):
        self.calls.append((method, target, params))
        return self.appearance if target == '/v1/appearance' else self.response


@pytest.fixture
def reader(tmp_path):
    value = Reader(tmp_path)
    value.save(document())
    return value


def serve(reader, path='/api/wall/panel/cpu', query='', headers=None):
    api = importlib.import_module('plugins.wall_api')
    return api.serve(path, query, HEADERS if headers is None else headers, reader)


def decoded(response, status=200):
    code, headers, raw = response
    assert code == status
    assert dict(headers)['Cache-Control'] == 'no-store'
    assert dict(headers)['Content-Type'] == 'application/json; charset=utf-8'
    value = json.loads(raw)
    assert value['ok'] is (status == 200)
    return value['data'] if status == 200 else value['error']


def test_layout_includes_only_bound_display_fields_expiry_and_appearance(reader):
    other = document(); other['id'] = 'private'; other['title'] = 'hidden-layout'
    reader.save(other)
    value = decoded(serve(reader, '/api/wall/layout'))
    assert set(value) == {'layout', 'appearance', 'expires'}
    assert value['expires'] == HEADERS['X-Boxmunge-Wall-Expires']
    assert value['appearance'] == {'theme': 'phosphor', 'mode': 'dark'}
    record = value['layout']
    assert record['id'] == 'office' and record['revision'].startswith('sha256:')
    assert 'source' not in record['document']['panels'][0]
    assert not any(word in json.dumps(value) for word in ['secret', 'params', 'hidden-layout', '"ext"'])
    assert reader.calls == [('GET', '/v1/appearance', None)]


def test_panel_uses_only_bound_app_arguments_and_project(reader):
    assert decoded(serve(reader)) == {'rows': [{'count': 3}], 'omitted_fields': 0, 'notice': ''}
    assert reader.calls == [('GET', '/v1/apps/shop/data/summary?arguments=%7B%22private%22%3A%22argument-secret%22%7D', None)]


@pytest.mark.parametrize('source,params,result,expected', [
    ('status.get', {}, {'projects': [{'project': 'shop', 'status': 'running', 'error': 'secret'}]}, {'projects': [{'project': 'shop', 'status': 'running'}]}),
    ('health.get', {}, {'healthy': True, 'exit_code': 0, 'checks': [{'name': 'caddy', 'status': 'ok', 'detail': 'secret'}]},
     {'healthy': True, 'exit_code': 0, 'checks': [{'name': 'Web server', 'status': 'ok'}]}),
    ('jobs.list', {'limit': 200}, {'jobs': [{'id': 'j', 'params': 'secret', 'error': {'code': 'failed', 'message': 'secret'}}]},
     {'jobs': [{'id': 'j', 'error': {'code': 'failed'}}]}),
    ('job.get', {'id': '01ARZ3NDEKTSV4RRFFQ69G5FAV'}, {'id': 'j', 'result': 'secret'}, {'id': 'j', 'error': None}),
    ('project.get', {}, {'project': 'shop', 'lifecycle': 'running', 'git_manifest': '/secret',
                         'staging': {'active': True, 'id': 'secret-id', 'ref': 'secret-ref', 'state': 'ready'}},
     {'project': 'shop', 'lifecycle': 'running', 'quarantine': False, 'staging': {'active': True}}),
    ('backups.list', {}, {'snapshots': [{'name': 'secret', 'status': 'signed'}]}, {'snapshots': [{'status': 'signed'}]}),
    ('appearance.get', {}, {'theme': 'graphite', 'mode': 'light', 'private': 'secret'}, {'theme': 'graphite', 'mode': 'light'}),
    ('themes.list', {}, {'themes': [{'id': 'custom', 'error': '/secret'}]}, {'themes': [{'id': 'custom'}]}),
])
def test_safe_box_reads_use_existing_action_path(reader, source, params, result, expected):
    doc = document({'box': source, **({'project': '@scope'} if source in {'project.get', 'backups.list'} else {})})
    doc['panels'][0]['params'] = params
    reader.save(doc)
    reader.response = (200, {'ok': True, 'data': result})
    assert decoded(serve(reader)) == expected
    method, target, bound = reader.calls[0]
    assert (method, target) == ('POST', '/v1/actions/' + source)
    assert bound == ({'limit': 50} if source == 'jobs.list' else {'project': 'shop'} if source in {'project.get', 'backups.list'} else params)


@pytest.mark.parametrize('kind', ['stat', 'sparkline', 'heading', 'health-strip', 'table', 'timeline', 'status-grid', 'chart', 'feed', 'donut'])
def test_fixed_safe_panel_types(reader, kind):
    reader.save(document(kind=kind))
    decoded(serve(reader))


@pytest.mark.parametrize('source', ['project.logs', 'security.project', 'security.summary', 'app.catalog', 'app.action',
                                    'project.pause', 'job.events', 'future.read'])
def test_sensitive_grant_never_authorizes_screen_source(reader, source):
    assert reader.grant['sensitive'] == ['logs', 'security'] and reader.grant['manage']
    reader.save(document({'box': source}))
    assert 'status screen' in decoded(serve(reader), 403)['message']
    assert reader.calls == []


@pytest.mark.parametrize('kind', ['app-panels', 'future-widget', 'action'])
def test_unsupported_types_cannot_read_even_safe_sources(reader, kind):
    reader.save(document(kind=kind))
    decoded(serve(reader), 403)
    assert reader.calls == []


def test_action_layout_has_label_and_risk_only(reader):
    doc = document(kind='action')
    panel = doc['panels'][0]; del panel['source']
    panel['action'] = {'app': 'shop', 'name': 'restart'}
    reader.save(doc)
    shown = decoded(serve(reader, '/api/wall/layout'))['layout']['document']['panels'][0]
    assert shown == {key: panel[key] for key in ('id', 'type', 'title', 'at')} | {'risk': 'Approval required'}
    decoded(serve(reader), 403)
    assert reader.calls == [('GET', '/v1/appearance', None)]


@pytest.mark.parametrize('path', ['/api/wall/layout', '/api/wall/panel/cpu'])
@pytest.mark.parametrize('query', ['project=other', 'source=security.project', 'arguments={}', 'cursor=x', '&', '?'])
def test_any_query_refused_before_io(reader, path, query):
    decoded(serve(reader, path, query), 400)
    assert reader.calls == []


@pytest.mark.parametrize('path', ['/api/wall/panel/other', '/api/wall/panel/CPU', '/api/wall/panel/../cpu',
                                   '/api/wall/panel/%63pu', '/api/wall/panel/cpu/extra', '/api/wall/panel/'])
def test_unbound_and_noncanonical_panels_refused(reader, path):
    decoded(serve(reader, path), 404)
    assert reader.calls == []


@pytest.mark.parametrize('headers', [{}, {'X-Boxmunge-Wall': ''},
    {**HEADERS, 'X-Boxmunge-Wall': 'office@shop@other'}, {**HEADERS, 'X-Boxmunge-Wall': '../office'},
    {**HEADERS, 'X-Boxmunge-Wall': 'Office'}, {**HEADERS, 'X-Boxmunge-Wall': 'office@'},
    {**HEADERS, 'X-Boxmunge-Wall': 'office@../shop'}])
def test_missing_and_malformed_bindings_fail_before_io(reader, headers):
    decoded(serve(reader, headers=headers), 403)
    assert reader.calls == []


@pytest.mark.parametrize('expiry', [None, '', '2027-01-01', '2027-02-30T00:00:00Z', '2027-01-01T12:00:00', 'garbage'])
def test_bad_expiry_fails_closed(reader, expiry):
    headers = dict(HEADERS)
    if expiry is None: del headers['X-Boxmunge-Wall-Expires']
    else: headers['X-Boxmunge-Wall-Expires'] = expiry
    decoded(serve(reader, headers=headers), 503)
    assert reader.calls == []


@pytest.mark.parametrize('name', list(HEADERS))
def test_duplicate_trusted_headers_refused(reader, name):
    headers = Message()
    for key, value in HEADERS.items(): headers[key] = value
    headers[name.lower()] = HEADERS[name]
    decoded(serve(reader, headers=headers), 503 if name.endswith('Expires') else 403)
    assert reader.calls == []


def test_case_insensitive_headers_and_fractional_expiry(reader):
    headers = {key.lower(): value for key, value in HEADERS.items()}
    headers['x-boxmunge-wall-expires'] = '2027-01-01T12:00:00.123456Z'
    assert decoded(serve(reader, '/api/wall/layout', headers=headers))['expires'] == headers['x-boxmunge-wall-expires']


def test_layout_overrides_revision_and_panel_reads_reload(reader):
    before = decoded(serve(reader, '/api/wall/layout'))['layout']['revision']
    doc = document(); doc['title'] = 'New title'; doc['panels'][0]['params'] = {'changed': True}
    reader.save(doc, override=True)
    value = decoded(serve(reader, '/api/wall/layout'))['layout']
    assert value['revision'] != before and value['document']['title'] == 'New title'
    decoded(serve(reader))
    assert 'changed' in reader.calls[-1][1]


@pytest.mark.parametrize('damaged', [False, True])
def test_removed_or_damaged_layout_is_visible_without_reading_panels(reader, damaged):
    path = reader.assets / 'layouts/office.json'
    if damaged: path.write_text('{broken')
    else: path.unlink()
    value = decoded(serve(reader, '/api/wall/layout'))['layout']
    assert value['document'] is None and 'dashboard' in value['error']
    decoded(serve(reader), 422 if damaged else 404)
    assert reader.calls == [('GET', '/v1/appearance', None)]


def test_project_scope_needs_binding(reader):
    decoded(serve(reader, headers={**HEADERS, 'X-Boxmunge-Wall': 'office'}), 403)
    assert reader.calls == []


def test_unscoped_layout_needs_no_project(reader):
    doc = document({'box': 'health.get'}); del doc['scope']; doc['panels'][0]['params'] = {}
    reader.save(doc)
    reader.response = (200, {'ok': True, 'data': {'checks': []}})
    assert decoded(serve(reader, headers={**HEADERS, 'X-Boxmunge-Wall': 'office'})) == {'checks': []}


@pytest.mark.parametrize('response', [(500, {'ok': False, 'error': {'message': '/secret/path', 'code': 'failed'}}),
    (200, {'ok': True, 'data': []}), (200, {'ok': False}), (200, {}), (200, {'ok': True, 'data': {'json': 'broken'}})])
def test_unexpected_or_refused_apid_result_is_never_relayed(reader, response):
    reader.response = response
    error = decoded(serve(reader), 503)
    assert 'secret' not in json.dumps(error)


@pytest.mark.parametrize('status', [403, 404])
def test_panel_naming_an_unreadable_project_gets_a_fixed_message(reader, status):
    reader.response = (status, {'ok': False, 'error': {'message': '/secret/path', 'code': 'forbidden'}})
    error = decoded(serve(reader), 403)
    assert error['message'] == 'This panel is not available on this screen.' and 'secret' not in json.dumps(error)


@pytest.mark.parametrize('source,params,result,expected', [
    ('metrics.get', {'limit': 5}, {'interval_s': 2, 'cpus': 1, 'samples': [], 'host': '/secret'}, {'interval_s': 2, 'cpus': 1, 'samples': []}),
    ('traffic.get', {}, {'step_s': 10, 'since': None, 'windows': [], 'unavailable': [], 'firewall': {'x': 1}},
     {'step_s': 10, 'since': None, 'windows': [], 'unavailable': []}),
])
def test_box_sources_are_projected_on_the_screen_read(reader, source, params, result, expected):
    doc = document({'box': source}, 'chart')
    doc['panels'][0]['params'] = params
    reader.save(doc)
    reader.response = (200, {'ok': True, 'data': result})
    assert decoded(serve(reader)) == expected
    assert reader.calls[0][1] == '/v1/actions/' + source


def test_unreachable_reader_is_closed(reader):
    def unavailable(*args): raise OSError('/secret/socket')
    unavailable.assets, unavailable.overrides = reader.assets, reader.overrides
    assert 'secret' not in json.dumps(decoded(serve(unavailable), 503))


def test_adapter_transport_error_is_closed(reader):
    class TransportError(Exception):
        pass
    def unavailable(*args): raise TransportError('/secret/socket')
    unavailable.assets, unavailable.overrides = reader.assets, reader.overrides
    assert 'secret' not in json.dumps(decoded(serve(unavailable), 503))


@pytest.mark.parametrize('source', [{'app': 'shop', 'data': 'bad-name'}, {'app': '@scope', 'data': 'summary'}])
def test_invalid_or_oversize_app_binding_never_calls_reader(reader, source):
    doc = document(source)
    if source['data'] == 'summary':
        doc['panels'][0]['params'] = {'a': 'x' * 16000, 'b': 'x' * 16000}
    reader.save(doc)
    decoded(serve(reader), 403)
    assert reader.calls == []


def test_literal_app_arguments_are_not_scope_substituted(reader):
    doc = document(); doc['panels'][0]['params'] = {'literal': '@scope'}
    reader.save(doc)
    decoded(serve(reader))
    from urllib.parse import parse_qs, urlsplit
    arguments = parse_qs(urlsplit(reader.calls[0][1]).query)['arguments'][0]
    assert json.loads(arguments) == {'literal': '@scope'}


@pytest.mark.parametrize('appearance', [{}, {'theme': '../secret', 'mode': 'dark'}, {'theme': 'graphite', 'mode': 'other'}])
def test_invalid_appearance_is_refused(reader, appearance):
    reader.appearance = (200, {'ok': True, 'data': appearance})
    decoded(serve(reader, '/api/wall/layout'), 503)


def test_unrelated_routes_return_none_without_io(reader):
    for path in ['/api/status', '/api/layouts', '/wall/', '/api/walls', '/api/wallish']:
        assert serve(reader, path) is None
    assert reader.calls == []


def test_shared_module_is_dependency_free_and_dual_import_works():
    import ast
    import runpy
    import sys
    root = Path(__file__).resolve().parents[1]
    api = importlib.import_module('plugins.wall_api')
    views = importlib.import_module('plugins.wall_views')
    assert api.wall_views is views
    assert not (root / 'src/boxmunge/api/wall_views.py').exists()
    for node in ast.walk(ast.parse(Path(views.__file__).read_text())):
        if isinstance(node, ast.ImportFrom): assert not (node.module or '').startswith('boxmunge')
        if isinstance(node, ast.Import): assert not any(item.name.startswith('boxmunge') for item in node.names)
    sys.path.insert(0, str(root / 'plugins'))
    try:
        assert callable(runpy.run_path(str(root / 'plugins/wall_api.py'))['serve'])
    finally:
        sys.path.pop(0)
