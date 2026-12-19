# SPDX-License-Identifier: Apache-2.0
"""Bounded owner ceremonies and inline status screen transport, without listeners."""
import io
import json

import pytest

from plugins import dev_server, wall_guard
from plugins.routes import POST_ROUTES, post_route
from tests.test_wall_guard import forbidden, make_handler

APPROVAL = '01ARZ3NDEKTSV4RRFFQ69G5FAV'
SCREEN = 'a' * 64
OPERATIONS = [
    ('create', {'layout': 'wall-office', 'label': 'Office TV'}),
    ('create', {'layout': 'wall-office', 'label': 'Office TV', 'project': 'shop', 'days': 90}),
    ('extend', {'id': SCREEN}),
    ('extend', {'id': SCREEN, 'days': 7}),
    ('end', {'id': SCREEN}),
    ('end', {'id': 'all'}),
]
INVALID = [
    ('create', {}), ('create', {'layout': 'office', 'label': ''}),
    *[('create', {'layout': 'office', 'label': label}) for label in
      ('   ', 'x' * 41, 'Office\nTV', 'Office\u202eTV', 'Office\u200bTV', '\ud800')],
    *[('create', {'layout': layout, 'label': 'TV'}) for layout in
      ('../office', 'Office', 'a' * 64, '', 1)],
    *[('create', {'layout': 'office', 'label': 'TV', 'project': project}) for project in
      (None, '@scope', 'UPPER', 'x' * 64, [], '')],
    *[(operation, {**params, 'days': days}) for operation, params in
      [('create', {'layout': 'office', 'label': 'TV'}), ('extend', {'id': SCREEN})]
      for days in (True, 30.0, '30', 1, 91, None)],
    *[(operation, {'id': identifier}) for operation in ('extend', 'end')
      for identifier in ('', 'a' * 63, 'A' * 64, '../all', None, [])],
    ('extend', {'id': 'all'}), ('end', {'id': SCREEN, 'days': 30}),
    ('extend', {'id': SCREEN, 'host': 'other.example'}),
    ('create', {'layout': 'office', 'label': 'TV', 'turn_on': True}),
]


@pytest.mark.parametrize('operation,params', OPERATIONS)
def test_screen_approvals_use_the_existing_ceremony(operation, params):
    body = {'action': 'walls.' + operation, 'params': params, 'return_to': '/#screens'}
    assert post_route('/api/approval', body, fixture=False) == ('/v1/approvals', body)


def test_sessions_view_has_an_exact_approval_ceremony():
    body = {'action': 'security.summary', 'params': {'view': 'sessions'}}
    assert post_route('/api/approval', body, fixture=False) == ('/v1/approvals', body)
    for params in ({}, {'view': 'audit'}, {'view': 'passkeys'}, {'view': 'sessions', 'project': 'shop'}, [], None):
        with pytest.raises(ValueError):
            post_route('/api/approval', {**body, 'params': params}, fixture=False)


@pytest.mark.parametrize('operation,params', OPERATIONS)
def test_inline_mapping_requires_a_fresh_approval(operation, params):
    path = '/api/status-screens/' + operation
    assert path in POST_ROUTES
    assert post_route(path, {'params': params, 'approval_id': APPROVAL}, fixture=False) == (
        '/v1/actions/walls.' + operation, {'params': params, 'approval': {'approval_id': APPROVAL}})
    for extra in ({}, {'approval_id': ''}, {'approval_id': APPROVAL, 'action': 'sessions.end'},
                  {'approval_id': APPROVAL, 'approval': {'approval_id': APPROVAL}}):
        with pytest.raises(ValueError):
            post_route(path, {'params': params, **extra}, fixture=False)


@pytest.mark.parametrize('operation,params', INVALID)
@pytest.mark.parametrize('ceremony', [True, False])
def test_invalid_screen_parameters_are_refused(operation, params, ceremony):
    path = '/api/approval' if ceremony else '/api/status-screens/' + operation
    body = {'action': 'walls.' + operation, 'params': params} if ceremony else {'params': params, 'approval_id': APPROVAL}
    with pytest.raises(ValueError):
        post_route(path, body, fixture=False)


@pytest.mark.parametrize('path', ['/api/status-screens/remove', '/api/status-screens/create?x=1',
                                 '/api/status-screens/Create', '/api/status-screens/end/'])
def test_unlisted_screen_execution_paths_are_not_post_routes(path):
    assert path not in POST_ROUTES
    with pytest.raises(ValueError):
        post_route(path, {'params': {'id': SCREEN}, 'approval_id': APPROVAL}, fixture=False)


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('operation,params', OPERATIONS)
def test_handler_forwards_proof_and_inline_result_unchanged(production, operation, params):
    h = make_handler('/api/status-screens/' + operation, 'POST', production=production, screen=False)
    body = json.dumps({'params': params, 'approval_id': APPROVAL}).encode()
    h.rfile = io.BytesIO(body)
    h.headers.replace_header('Content-Length', str(len(body)))
    h.headers['X-Boxmunge-Session-Proof'] = 'fresh.proof'
    result = {'id': SCREEN, 'url': 'https://dashboard.example/__boxmunge/wall?code=one-time'} if operation == 'create' else {}
    response = {'ok': True, 'data': result}
    calls = []
    h._request_api = lambda *a, **kw: calls.append((a, kw)) or (200, response)
    h.do_POST()
    assert h.statuses == [200]
    assert json.loads(h.wfile.getvalue()) == response
    assert calls == [(('POST', '/v1/actions/walls.' + operation), {
        'document': {'params': params, 'approval': {'approval_id': APPROVAL}},
        'lane': 'control', 'proof': 'fresh.proof'})]


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('action,params', [('walls.create', {'layout': 'office', 'label': 'TV'}),
    ('walls.extend', {'id': SCREEN}), ('walls.end', {'id': SCREEN}),
    ('security.summary', {'view': 'sessions'})])
def test_approval_handler_preserves_gate_proof_and_url(production, action, params):
    h = make_handler('/api/approval', 'POST', production=production, screen=False)
    document = {'action': action, 'params': params, 'return_to': '/#screens'}
    body = json.dumps(document).encode()
    h.rfile = io.BytesIO(body)
    h.headers.replace_header('Content-Length', str(len(body)))
    h.headers['X-Boxmunge-Session-Proof'] = 'fresh.proof'
    h.server.dev_gate_origin = 'http://127.0.0.1:47414'
    response = {'ok': True, 'data': {'approval_id': APPROVAL,
        'approve_url': 'https://auth.example/approve/' + APPROVAL}}
    calls = []
    h._request_api = lambda *a, **kw: calls.append((a, kw)) or (200, response)
    h.do_POST()
    assert h.statuses == [200]
    assert calls == [(('POST', '/v1/approvals'), {
        'document': document, 'lane': 'control', 'proof': 'fresh.proof'})]
    expected = ('https://auth.example' if production else h.server.dev_gate_origin) + '/approve/' + APPROVAL
    assert json.loads(h.wfile.getvalue())['data'] == {'approval_id': APPROVAL, 'approve_url': expected}


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('path', ['/api/wall/layout', '/api/wall/panel/health'])
def test_real_screen_modules_use_the_shared_dispatch_and_reader(production, path, tmp_path):
    pytest.importorskip('plugins.wall_api')
    h = make_handler(path, production=production)
    h.headers.replace_header('X-Boxmunge-Wall', 'overview')
    h.headers['X-Boxmunge-Wall-Expires'] = '2027-01-17T12:00:00Z'
    h.server.layout_overrides = tmp_path / 'layouts'
    h._owner_GET = h._local_session = h._layout_mutation = forbidden
    calls = []

    def read(method, target, params=None, *, lane):
        calls.append((method, target, params, lane))
        data = {'theme': 'graphite', 'mode': 'dark'} if target == '/v1/appearance' else {'checks': []}
        return 200, {'ok': True, 'data': data}

    h._request_api = read
    h.do_GET()
    assert h.statuses == [200]
    body = json.loads(h.wfile.getvalue())
    assert body['ok'] is True
    if path.endswith('/layout'):
        assert body['data']['layout']['id'] == 'overview'
        assert body['data']['expires'] == h.headers['X-Boxmunge-Wall-Expires']
        assert calls == [('GET', '/v1/appearance', None, 'wall')]
    else:
        assert body['data'] == {'checks': []}
        assert calls == [('POST', '/v1/actions/health.get', {}, 'wall')]


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('path', ['/wall/', '/wall/wall.js', '/api/wall/layout', '/api/wall/panel/cpu', '/favicon.ico'])
def test_owner_request_never_enters_screen_serving(monkeypatch, production, path):
    monkeypatch.setattr(wall_guard, 'import_module', forbidden)
    h = make_handler(path, production=production, screen=False)
    h._owner_GET = forbidden
    h.do_GET()
    assert h.statuses == [403]


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('operation,params', OPERATIONS)
def test_screen_refusal_precedes_owner_body_and_editor_handlers(monkeypatch, production, operation, params):
    monkeypatch.setattr(wall_guard, 'import_module', forbidden)
    h = make_handler('/api/status-screens/' + operation, 'POST', production=production)
    h._owner_POST = h._local_session = h._layout_mutation = h._request_api = forbidden
    h.do_POST()
    assert h.statuses == [403]
    assert h.rfile.tell() == 0


@pytest.mark.parametrize('filename,kind', [('screens.js', 'text/javascript; charset=utf-8'),
    ('screens-strings.js', 'text/javascript; charset=utf-8'), ('screens.css', 'text/css; charset=utf-8')])
@pytest.mark.parametrize('production', [False, True])
def test_owner_screen_assets_are_registered_and_dispatch(production, filename, kind):
    assert dev_server.ASSETS['/' + filename] == (filename, kind)
    h = make_handler('/' + filename, production=production, screen=False)
    h._local_session = lambda method: False
    calls = []
    h._asset = lambda *args: calls.append(args)
    h.do_GET()
    assert calls == [(filename, kind)]
