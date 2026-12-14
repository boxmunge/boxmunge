# SPDX-License-Identifier: Apache-2.0
"""Security approvals reach their requester over both reconnect reads and SSE."""
from dataclasses import replace
from datetime import datetime, timezone
import json

import pytest
import yaml

from boxmunge.api.job_writer import new_record, publish
from boxmunge.api.principal import Principal
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import make_proof
from boxmunge.api.webauthn import decode
from boxmunge.plugin_root_flags import RootFlags
from tests.api import test_plugin_authorization as shared
from tests.api.test_sse import messages

system = shared.system


@pytest.mark.parametrize('name,params', [
    ('sessions.end', {'id': 'a' * 64}),
    ('security.summary', {}),
    ('security.summary', {'view': 'sessions'}),
    ('supply_chain.summary', {}),
    ('supply_chain.project', {'project': 'myapp'}),
    ('project.logs', {'project': 'myapp'}),
    ('security.project', {'project': 'myapp'}),
    ('project.rollback', {'project': 'myapp'}),
])
def test_security_approval_pending_and_approved_reach_only_requester(system, paths, name, params):
    invoker, auth, device, session, doc = system
    # No app-action or pause permission: each flow must use its own admission.
    shared.consent(paths, {'myapp': {'dashboard': 'manage' if name == 'project.rollback' else 'observe'}})
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text('version: 1\nplatform_actions: [project.rollback]\napp_action: false\n')
    policy.chmod(0o644)
    if name in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', name)
    elif name != 'project.rollback':
        RootFlags.set_security(paths, 'dashboard', True)
    if name == 'project.rollback':
        # State pinning is covered by release-plan tests; exercise approval
        # visibility independently of preparing a deployed release here.
        action = invoker._registry.get(name)
        invoker._registry._actions[name] = replace(action, resolve=lambda p, paths: {'state': 'release'})
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    # POST exercises schema validation, live access and session-proof admission.
    status, response = app.handle('POST', '/v1/approvals', json.dumps({
        'action': name, 'params': params,
        'session_proof': make_proof(shared.KEY, session, 'dashboard'),
    }).encode())
    assert status == 200, response
    identifier = response['data']['approval_id']
    doc['plugins']['other'] = {**doc['plugins']['dashboard'], 'uid': 62001, 'host': 'other.example.com'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    other = ApiApp(invoker, Principal.plugin('other'), mode='installed')
    shared.consent(paths, {'myapp': {'dashboard': 'manage' if name == 'project.rollback' else 'observe', 'other': 'manage'}})
    RootFlags.set_security(paths, 'other', True)
    for sensitive in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'myapp', 'other', sensitive)
    stream = app.event_stream('/v1/events', None)
    other_stream = other.event_stream('/v1/events', None)
    try:
        initial = [event for event in messages(b''.join(stream.initial)) if event['event'] == 'approval']
        assert initial[-1]['data']['data']['status'] == 'pending'
        assert initial[-1]['data']['data']['approval_id'] == identifier
        assert not [event for event in messages(b''.join(other_stream.initial)) if event['event'] == 'approval']
        assert app.handle('GET', '/v1/approvals/' + identifier, None)[1]['data']['status'] == 'pending'
        pending = auth.ceremonies.pending(identifier, 'approve')
        auth.ceremonies.complete(identifier, 'approve', device.response(decode(pending['challenge']), counter=2))
        expected = {'approval_id': identifier, 'status': 'approved', 'expires': pending['expires']}
        assert messages(b''.join(stream._approval_events()))[-1]['data']['data'] == expected
        assert app.handle('GET', '/v1/approvals', None)[1]['data'] == {'approvals': [expected]}
        assert app.handle('GET', '/v1/approvals/' + identifier, None)[1]['data'] == expected
        assert other.handle('GET', '/v1/approvals', None)[1]['data'] == {'approvals': []}
        assert other.handle('GET', '/v1/approvals/' + identifier, None)[0] == 404
        assert messages(b''.join(other_stream._approval_events())) == []
        if name == 'sessions.end':
            job = invoker.invoke(name, params, shared.PLUGIN, approval={'approval_id': identifier}).data
            assert app.handle('GET', '/v1/jobs/' + job['id'], None)[1]['data'] == job
            listed = invoker.invoke('jobs.list', {}, shared.PLUGIN).data['jobs']
            assert job in listed
            RootFlags.set_security(paths, 'dashboard', False)
            assert app.handle('GET', '/v1/jobs/' + job['id'], None)[0] == 403
            assert invoker.invoke('jobs.list', {}, shared.PLUGIN).data['jobs'] == []
        elif name in ('project.logs', 'security.project'):
            RootFlags.revoke_sensitive(paths, 'myapp', 'dashboard', name)
        elif name == 'project.rollback':
            shared.consent(paths, {'myapp': {'dashboard': 'observe'}})
        else:
            RootFlags.set_security(paths, 'dashboard', False)
        assert app.handle('GET', '/v1/approvals', None)[1]['data'] == {'approvals': []}
        assert app.handle('GET', '/v1/approvals/' + identifier, None)[0] == 404
    finally:
        stream.close()
        other_stream.close()


@pytest.mark.parametrize('name,project,params', [
    ('sessions.end', None, {'id': 'a' * 64}),
    ('project.backup', 'myapp', {'project': 'myapp'}),
    ('app.action', 'myapp', {'project': 'myapp', 'name': 'refresh', 'arguments': '{}'}),
])
@pytest.mark.parametrize('stored', [False, True])
def test_other_plugin_jobs_are_hidden_before_and_after_handler(system, paths, name, project, params, stored):
    invoker, _, _, _, _ = system
    RootFlags.set_security(paths, 'dashboard', True)
    job = new_record('01J' + 'A' * 23, name, params, 'plugin:other', project, datetime.now(timezone.utc))
    if stored:
        publish(paths, job)
    else:
        # A handler returning a record must pass the same final result filter.
        action = invoker._registry.get('job.get')
        invoker._registry._actions[action.name] = replace(action, handler=lambda p, c: job)
        action = invoker._registry.get('jobs.list')
        invoker._registry._actions[action.name] = replace(action, handler=lambda p, c: {'jobs': [job]})
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    assert app.handle('GET', '/v1/jobs/' + job['id'], None)[0] == 403
    assert invoker.invoke('jobs.list', {}, shared.PLUGIN).data == {'jobs': []}
