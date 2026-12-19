# SPDX-License-Identifier: Apache-2.0
"""Installed and preview handlers exercise the real bound API without sockets."""
from dataclasses import replace
import json

import pytest

from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags
from tests.api.test_plugin_access_enforcement import installed as installed_plugin, request
from tests.test_wall_api import HEADERS, Reader, document
from tests.test_wall_guard import forbidden, make_handler

installed = installed_plugin


@pytest.mark.parametrize('production', [False, True])
@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('path', ['/api/wall/layout', '/api/wall/panel/cpu'])
def test_real_dispatch_uses_bound_api_and_read_lane(tmp_path, production, method, path):
    reader = Reader(tmp_path)
    reader.save(document())
    h = make_handler(path, method, production=production)
    h.headers.replace_header('X-Boxmunge-Wall', HEADERS['X-Boxmunge-Wall'])
    h.headers['X-Boxmunge-Wall-Expires'] = HEADERS['X-Boxmunge-Wall-Expires']
    h.server.assets, h.server.layout_overrides = reader.assets, reader.overrides
    h._owner_GET = forbidden
    lanes = []
    def read(method, target, params=None, *, lane):
        lanes.append(lane)
        return reader(method, target, params)
    h._request_api = read
    getattr(h, 'do_' + method)()
    assert h.statuses == [200]
    assert lanes == ['wall']
    if method == 'HEAD':
        assert h.wfile.getvalue() == b''
    else:
        value = json.loads(h.wfile.getvalue())
        assert value['ok'] is True
        assert 'argument-secret' not in json.dumps(value)


@pytest.mark.parametrize('source', ['project.logs', 'security.project'])
def test_real_sensitive_grants_never_reach_apid(installed, paths, tmp_path, source):
    from plugins.wall_api import serve
    app, _, _ = installed
    BoxConsent.add(paths, 'shop', 'dashboard', 'manage', 'root')
    for name in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'shop', 'dashboard', name)
    action = app._invoker._registry.get(source)
    app._invoker._registry._actions[source] = replace(action, param_check=lambda p: 'reached sensitive read')
    # The installed plugin passes consent and root flags and reaches the
    # action's parameter check. The screen must refuse before that route.
    status, result = request(app, source, {'project': 'shop'})
    assert status == 422 and 'reached sensitive read' in result['error']['message']
    reader = Reader(tmp_path)
    doc = document({'box': source, 'project': '@scope'})
    doc['panels'][0]['params'] = {}
    reader.save(doc)
    calls = []
    def read(method, target, params=None):
        calls.append((method, target, params))
        return app.handle(method, target, json.dumps({'params': params}).encode())
    read.assets, read.overrides = reader.assets, reader.overrides
    status, _, raw = serve('/api/wall/panel/cpu', '', HEADERS, read)
    assert status == 403 and 'status screen' in json.loads(raw)['error']['message']
    assert calls == []
