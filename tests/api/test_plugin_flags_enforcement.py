# SPDX-License-Identifier: Apache-2.0
"""Root flags stay independent of all three consent levels and of registration."""
from dataclasses import replace
import json

import pytest

from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.webauthn import decode
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags
from tests.api.test_plugin_access_enforcement import installed as installed_fixture, request
from tests.api.test_plugin_authorization import system as system_fixture

installed, system = installed_fixture, system_fixture


@pytest.mark.parametrize('name', ['status.get', 'appearance.get', 'app.catalog', 'sessions.end'])
def test_corrupt_flags_deny_every_plugin_route(installed, paths, name):
    app, _, _ = installed
    (paths.config / 'plugin-root-flags.yml').write_text('version: broken\n')
    params = {'project': 'shop'} if name == 'app.catalog' else {'id': 'a' * 64} if name == 'sessions.end' else {}
    status, result = request(app, name, params)
    assert status == 403, result
    assert 'plugin-root-flags.yml' in result['error']['message']


@pytest.mark.parametrize('name', ['project.logs', 'security.project'])
@pytest.mark.parametrize('scope', [None, 'shop', 'other'])
@pytest.mark.parametrize('level', ['observe', 'operate', 'manage'])
@pytest.mark.parametrize('source', ['box', 'snapshot'])
def test_sensitive_reads_need_matching_root_flag(installed, paths, name, scope, level, source):
    app, _, _ = installed
    if source == 'box':
        BoxConsent.add(paths, '*', 'dashboard', level, 'root')
    else:
        directory = paths.config / 'plugin-consent'
        directory.mkdir(mode=0o755)
        (directory / 'shop.json').write_text(json.dumps({'release_id': 'current', 'consent': {'allow': {'dashboard': level}}}))
        (directory / 'shop.json').chmod(0o644)
        paths.project_deploy_state('shop').write_text('{"current_ref":"current"}')
    if scope:
        RootFlags.grant_sensitive(paths, scope, 'dashboard', name)
    action = app._invoker._registry.get(name)
    app._invoker._registry._actions[name] = replace(action, param_check=lambda p: 'reached sensitive read')
    status, result = request(app, name, {'project': 'shop'})
    assert status == (422 if scope == 'shop' else 403), result


def test_stale_snapshot_has_no_custom_consent_but_default_reads_work(installed, paths):
    app, _, _ = installed
    directory = paths.config / 'plugin-consent'
    directory.mkdir(mode=0o755)
    (directory / 'shop.json').write_text(json.dumps({'release_id': 'old', 'consent': {'allow': {'dashboard': 'manage'}}}))
    (directory / 'shop.json').chmod(0o644)
    paths.deploy_state.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state('shop').write_text('{"current_ref":"new"}')
    assert request(app, 'app.catalog', {'project': 'shop'})[0] == 403
    assert request(app, 'status.get', {})[0] == 200


@pytest.mark.parametrize('name,params', [('security.summary', {}), ('supply_chain.summary', {}),
                                       ('supply_chain.project', {'project': 'myapp'}),
                                       ('sessions.end', {'id': 'a' * 64}),
                                       ('project.logs', {'project': 'myapp'}),
                                       ('security.project', {'project': 'myapp'})])
def test_security_flag_still_requires_passkey_per_use(system, paths, name, params):
    invoker, auth, device, _, _ = system
    principal = Principal.plugin('dashboard')
    with pytest.raises(ActionError) as exc:
        invoker.invoke(name, params, principal)
    assert exc.value.code is ErrorCode.FORBIDDEN
    if name in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', name)
    else:
        RootFlags.set_security(paths, 'dashboard', True)
    action = invoker._registry.get(name)
    invoker._registry._actions[name] = replace(action, handler=lambda p, c: {}, result={'type': 'object'})
    with pytest.raises(ActionError) as exc:
        invoker.invoke(name, params, principal)
    assert exc.value.code is ErrorCode.APPROVAL_REQUIRED
    requested = auth.ceremonies.request_approval(principal, name, params)
    pending = auth.ceremonies.pending(requested['approval_id'], 'approve')
    auth.ceremonies.complete(pending['id'], 'approve', device.response(decode(pending['challenge']), counter=2))
    approval = {'approval_id': pending['id']}
    invoker.invoke(name, params, principal, approval=approval)
    if name != 'sessions.end':
        with pytest.raises(ActionError):
            invoker.invoke(name, params, principal, approval=approval)
    if name in ('project.logs', 'security.project'):
        RootFlags.revoke_sensitive(paths, 'myapp', 'dashboard', name)
    else:
        RootFlags.set_security(paths, 'dashboard', False)
    with pytest.raises(ActionError) as exc:
        invoker.invoke(name, params, principal, approval=approval)
    assert exc.value.code is ErrorCode.FORBIDDEN


def test_socket_three_levels_and_sensitive_flags(installed, paths, sock_path):
    from tests.api.unix_http import call, serving
    app, _, _ = installed
    registry = app._invoker._registry
    for name in ('app.action', 'project.backup', 'project.logs'):
        registry._actions[name] = replace(registry.get(name), param_check=lambda p: 'admitted to action checks')
    with serving(app, sock_path):
        for level, expected in [('observe', 403), ('operate', 403), ('manage', 422)]:
            BoxConsent.add(paths, 'shop', 'dashboard', level, 'root')
            assert call(sock_path, 'POST', '/v1/actions/project.backup', {'params': {'project': 'shop'}})[0] == expected
        BoxConsent.add(paths, 'shop', 'dashboard', 'operate', 'root')
        assert call(sock_path, 'POST', '/v1/actions/app.action',
                    {'params': {'project': 'shop', 'name': 'refresh', 'arguments': '{}'}})[0] == 422
        assert call(sock_path, 'POST', '/v1/actions/project.logs', {'params': {'project': 'shop'}})[0] == 403
        RootFlags.grant_sensitive(paths, 'shop', 'dashboard', 'project.logs')
        assert call(sock_path, 'POST', '/v1/actions/project.logs', {'params': {'project': 'shop'}})[0] == 422
