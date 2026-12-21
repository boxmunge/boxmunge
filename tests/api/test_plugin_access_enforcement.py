# SPDX-License-Identifier: Apache-2.0
"""Installed request admission uses root policy and consent, never request identity."""
import json
import os
from dataclasses import replace
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.plugin_access import BoxConsent
from tests.api.fakes import StubHost
from tests.api import test_plugin_authorization as shared

ceremony_system = shared.system


@pytest.fixture
def installed(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    paths.audit_log.touch()
    registration = {'version': 1, 'plugins': {'dashboard': {
        'revision': 'r1', 'host': 'ui.example.com', 'uid': 62000,
        'grant': {}, 'release': {'role': 'ui'}}}}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(registration))
    (paths.config / 'plugins.yml').chmod(0o644)
    (paths.config / 'plugin-access.yml').write_text('version: 1\nentries: {}\n')
    (paths.config / 'plugin-access.yml').chmod(0o644)
    registry = build_registry()
    calls = []
    responses = {'status.get': {'projects': []}, 'health.get': {'healthy': True, 'exit_code': 0, 'checks': []},
                 'jobs.list': {'jobs': []}, 'app.data': {'json': '{}'},
                 'app.catalog': {'project': 'shop', 'data': [], 'actions': []}}
    for name, response in responses.items():
        action = registry.get(name)
        def handler(params, ctx, response=response, name=name):
            calls.append((name, ctx.principal))
            return response
        registry._actions[name] = replace(action, handler=handler, state_check=None)
    grants = PluginGrants(paths, owner=os.getuid())
    auth = SimpleNamespace(grants=grants)
    invoker = Invoker(registry, paths, StubHost(), AuditLog(paths.audit_log, create=False), authorization=auth)
    return ApiApp(invoker, Principal.plugin('dashboard'), mode='installed'), calls, registration


def request(app, name, params):
    return app.handle('POST', '/v1/actions/' + name, json.dumps({'params': params}).encode())


@pytest.mark.parametrize('name,params', [('status.get', {}), ('health.get', {}), ('jobs.list', {}),
                                         ('status.get', {'project': 'other'})])
def test_default_reads_allowed_for_every_project_without_consent(installed, name, params):
    app, calls, _ = installed
    status, result = request(app, name, params)
    assert status == 200, result
    assert calls == [(name, Principal.plugin('dashboard'))]


@pytest.mark.parametrize('name,params', [('app.catalog', {'project': 'shop'}),
                                        ('app.data', {'project': 'shop', 'name': 'summary'})])
@pytest.mark.parametrize('source', ['none', 'snapshot', 'box', 'wildcard'])
def test_custom_app_data_needs_observe_consent(installed, paths, name, params, source):
    app, calls, _ = installed
    if source == 'snapshot':
        paths.deploy_state.mkdir(parents=True, exist_ok=True)
        paths.project_deploy_state('shop').write_text(json.dumps({'current_ref': 'r1', 'deployed_at': 'switch-one'}))
        directory = paths.config / 'plugin-consent'
        directory.mkdir(mode=0o755)
        (directory / 'shop.json').write_text(json.dumps({'release_id': 'r1', 'switch_id': 'switch-one', 'consent': {'allow': {'dashboard': 'observe'}}}))
        (directory / 'shop.json').chmod(0o644)
    elif source != 'none':
        BoxConsent.add(paths, '*' if source == 'wildcard' else 'shop', 'dashboard', 'observe', 'root')
    status, result = request(app, name, params)
    assert status == (403 if source == 'none' else 200), result
    assert bool(calls) == (source != 'none')
    if source == 'none':
        assert 'plugins: allow:' in result['error']['message']


@pytest.mark.parametrize('name,params', [('sessions.end', {'id': 'a' * 64}),
                                        ('project.logs', {'project': 'shop'}),
                                        ('projects.list', {})])
def test_consent_does_not_enable_unlisted_or_box_actions(installed, paths, name, params):
    app, _, _ = installed
    BoxConsent.add(paths, '*', 'dashboard', 'manage', 'root')
    status, result = request(app, name, params)
    assert status == 403, result


@pytest.mark.parametrize('name,params', [('status.get', {}), ('app.catalog', {'project': 'shop'}),
                                        ('appearance.get', {})])
def test_corrupt_access_file_denies_every_plugin_request(installed, paths, name, params):
    app, calls, _ = installed
    (paths.config / 'plugin-access.yml').write_text('{broken')
    status, result = request(app, name, params)
    assert status == 403, result
    assert 'plugin-access.yml' in result['error']['message']
    assert not calls


def test_plugin_cannot_choose_its_identity(installed, paths):
    app, calls, _ = installed
    BoxConsent.add(paths, 'shop', 'other', 'observe', 'root')
    status, result = request(app, 'app.data', {'project': 'shop', 'name': 'summary', 'plugin': 'other'})
    assert status == 422, result
    status, result = request(app, 'app.data', {'project': 'shop', 'name': 'summary'})
    assert status == 403, result
    assert not calls


def test_catalogue_mapping_is_complete_and_new_operations_fail_closed(installed):
    from boxmunge.api.plugin_permissions import OPERATION_NEEDS, REFUSED_OPERATIONS, enforce
    from boxmunge.plugin_policy import UI_ROLE_OPERATIONS
    app, _, _ = installed
    registry = app._invoker._registry
    assert set(OPERATION_NEEDS).isdisjoint(REFUSED_OPERATIONS)
    assert set(OPERATION_NEEDS) | REFUSED_OPERATIONS | set(UI_ROLE_OPERATIONS) == {a.name for a in registry.actions()}
    grant = app._invoker._authorization.grants.get('dashboard')
    with pytest.raises(ActionError) as exc:
        enforce(app._invoker.paths, grant, 'project.future', {'project': 'shop'})
    assert exc.value.code is ErrorCode.FORBIDDEN


def test_global_default_read_needs_no_invented_project():
    from boxmunge.plugin_access import Need, resolve
    from boxmunge.plugin_root_flags import RootFlags
    from boxmunge.plugin_consent_schema import parse_project_consent
    for name in ('status.get', 'appearance.get', 'themes.list', 'themes.asset'):
        assert resolve(plugin_policy.BoxPolicy(), BoxConsent(), parse_project_consent(None),
                       'dashboard', None, Need.PLATFORM_READ(name), flags=RootFlags()).allowed


@pytest.mark.parametrize('name', ['app.action', 'project.backup', 'project.health', 'project.pause',
                                  'project.resume', 'project.rollback', 'project.restore', 'project.deploy',
                                  'supply_chain.pin', 'supply_chain.unpin', 'supply_chain.approve'])
@pytest.mark.parametrize('tier', [None, 'observe', 'operate', 'manage'])
def test_three_levels_precede_action_checks(installed, paths, name, tier):
    app, _, _ = installed
    if tier:
        BoxConsent.add(paths, 'shop', 'dashboard', tier, 'root')
    registry = app._invoker._registry
    reached = []
    action = registry.get(name)
    def admitted(params):
        reached.append(name)
        return 'action ceremony and target checks follow consent'
    registry._actions[name] = replace(action, param_check=admitted)
    params = {'project': 'shop'}
    if name == 'app.action':
        params.update(name='refresh', arguments='{}')
    elif name in ('supply_chain.pin', 'supply_chain.unpin'):
        params['service'] = 'web'
        if name == 'supply_chain.pin':
            params['reason'] = 'hold this service'
    allowed = tier == 'manage' or (name == 'app.action' and tier == 'operate')
    status, result = request(app, name, params)
    assert status == (422 if allowed else 403), result
    assert reached == ([name] if allowed else [])


def test_app_job_results_need_app_data_consent(installed, paths):
    from boxmunge.api.plugin_scope import filter_result, visible_job
    app, _, _ = installed
    grant = app._invoker._authorization.grants.get('dashboard')
    platform = {'project': 'shop', 'action': 'project.backup', 'principal': 'plugin:dashboard'}
    custom = {'project': 'shop', 'action': 'app.action', 'principal': 'plugin:dashboard'}
    global_job = {'project': None, 'action': 'sessions.end', 'principal': 'plugin:dashboard'}
    assert visible_job(paths, grant, platform)
    assert not visible_job(paths, grant, custom)
    assert not visible_job(paths, grant, global_job)
    assert filter_result(grant, 'jobs.list', {'jobs': [platform, custom, global_job]}, paths)['jobs'] == [platform]
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'root')
    assert visible_job(paths, grant, custom)


def test_policy_load_error_denies_cosmetics_and_default_reads(installed, paths):
    app, calls, _ = installed
    (paths.config / 'plugin-policy.yml').write_text('version: 99\n')
    for name in ('appearance.get', 'status.get', 'themes.list'):
        status, result = request(app, name, {})
        assert status == 403
        assert 'plugin-policy.yml' in result['error']['message']
    assert not calls


def test_session_proof_rejected_for_other_plugin(ceremony_system, paths):
    from boxmunge.api.sessions import make_proof
    invoker, auth, _, session, doc = ceremony_system
    doc['plugins']['other'] = {**doc['plugins']['dashboard'], 'uid': 62001, 'host': 'other.example.com'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    BoxConsent.add(paths, 'myapp', 'other', 'manage', 'root')
    with pytest.raises(ActionError) as exc:
        invoker.invoke('project.backup', {'project': 'myapp'}, Principal.plugin('other'),
                       session_proof=make_proof(b's' * 32, session, 'dashboard'))
    assert exc.value.code is ErrorCode.APPROVAL_INVALID
    assert not list(paths.jobs_queue.glob('*.json'))


def test_approval_names_requesting_plugin(ceremony_system):
    from boxmunge.api.ui_api import UiService
    invoker, auth, _, _, _ = ceremony_system
    requested = auth.ceremonies.request_approval(Principal.plugin('dashboard'), 'project.pause', {'project': 'myapp'})
    rendered = UiService(auth).call('approval.options', {'id': requested['approval_id']})
    assert rendered['plugin'] == 'dashboard'
    assert 'Plugin: dashboard' in rendered['plan']
    assert 'myapp' in rendered['plan']


def test_consent_revocation_denies_signed_worker_admission(ceremony_system, paths):
    from boxmunge.api.admission import read
    from boxmunge.api.authorization import verify_worker
    from boxmunge.api.sessions import make_proof
    from boxmunge.state import StateError
    invoker, auth, _, session, _ = ceremony_system
    action = invoker._registry.get('project.backup')
    job = invoker.invoke(action.name, {'project': 'myapp'}, Principal.plugin('dashboard'),
                         session_proof=make_proof(b's' * 32, session, 'dashboard')).data
    plan = read(paths, job)['plan']
    BoxConsent.remove(paths, 'myapp', 'dashboard')
    with pytest.raises(StateError, match='invalid or revoked'):
        verify_worker(paths, job, plan, action, grants=auth.grants,
                      public_key=auth.key.public_key(), sessions=auth.sessions)


def test_project_health_needs_session_after_operate_consent(ceremony_system, paths):
    invoker, _, _, _, _ = ceremony_system
    with pytest.raises(ActionError) as exc:
        invoker.invoke('project.health', {'project': 'myapp'}, Principal.plugin('dashboard'))
    assert exc.value.code is ErrorCode.APPROVAL_INVALID


def test_socket_plugin_identity_and_consent(installed, paths, sock_path):
    from tests.api.unix_http import call, serving
    app, calls, _ = installed
    with serving(app, sock_path):
        status, result = call(sock_path, 'POST', '/v1/actions/status.get', {'params': {}})
        assert status == 200, result
        status, result = call(sock_path, 'POST', '/v1/actions/app.data',
                              {'params': {'project': 'shop', 'name': 'summary'}})
        assert status == 403, result
        BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'root')
        status, result = call(sock_path, 'POST', '/v1/actions/app.data',
                              {'params': {'project': 'shop', 'name': 'summary'}})
        assert status == 200, result
        status, result = call(sock_path, 'POST', '/v1/actions/app.data',
                              {'params': {'project': 'shop', 'name': 'summary', 'plugin': 'other'}})
        assert status == 422, result
    assert all(principal == Principal.plugin('dashboard') for _, principal in calls)


def test_smoke_session_ceremony_rejects_approval_and_records_session(ceremony_system, paths):
    from boxmunge.api.sessions import make_proof
    invoker, _, _, session, _ = ceremony_system
    action = invoker._registry.get('project.health')
    invoker._registry._actions[action.name] = replace(action, handler=lambda p, c: {'project': 'myapp', 'status': 'ok', 'exit_code': 0})
    with pytest.raises(ActionError) as exc:
        invoker.invoke(action.name, {'project': 'myapp'}, Principal.plugin('dashboard'),
                       approval={'approval_id': 'unused'}, session_proof=make_proof(b's' * 32, session, 'dashboard'))
    assert exc.value.code is ErrorCode.INVALID_PARAMS
    invoker.invoke(action.name, {'project': 'myapp'}, Principal.plugin('dashboard'),
                   session_proof=make_proof(b's' * 32, session, 'dashboard'))
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    accepted = next(record for record in records if record['action'] == action.name and record['outcome'] == 'accepted')
    assert accepted['params']['_ui_session']


def test_job_response_rechecks_custom_data_consent_after_handler(installed, paths):
    from datetime import datetime, timezone
    from boxmunge.api.job_writer import new_record
    app, _, _ = installed
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'root')
    record = new_record('01J' + 'A' * 23, 'app.action', {'project': 'shop', 'name': 'refresh', 'arguments': '{}'},
                        'plugin:dashboard', 'shop', datetime.now(timezone.utc))
    def handler(params, ctx):
        BoxConsent.remove(paths, 'shop', 'dashboard')
        return record
    action = app._invoker._registry.get('job.get')
    app._invoker._registry._actions[action.name] = replace(action, handler=handler)
    status, result = request(app, action.name, {'id': record['id']})
    assert status == 403, result


def test_job_read_policy_does_not_require_separate_project_detail_read(installed, paths):
    from datetime import datetime, timezone
    from boxmunge.api.job_writer import new_record
    app, _, _ = installed
    (paths.config / 'plugin-policy.yml').write_text('version: 1\nplatform_reads: [job.get]\n')
    (paths.config / 'plugin-policy.yml').chmod(0o644)
    record = new_record('01J' + 'B' * 23, 'project.backup', {'project': 'shop'},
                        'operator:ssh', 'shop', datetime.now(timezone.utc))
    action = app._invoker._registry.get('job.get')
    app._invoker._registry._actions[action.name] = replace(action, handler=lambda p, c: record)
    status, result = request(app, action.name, {'id': record['id']})
    assert status == 200, result


def test_catalogue_labels_platform_actions_manage(installed, paths):
    from boxmunge.api.plugin_catalog import entry_for
    app, _, _ = installed
    (paths.state / 'projects.txt').write_text('shop\n')
    BoxConsent.add(paths, 'shop', 'dashboard', 'manage', 'root')
    grant = app._invoker._authorization.grants.get('dashboard')
    entry = entry_for(paths, grant, app._invoker._registry.get('project.backup'))
    assert entry['project_tiers'] == {'shop': 'manage'}
    assert entry['effective_tier'] == 'manage'


@pytest.mark.parametrize('release', [None, {}, {'role': 'assistant'}])
def test_appearance_write_requires_explicit_ui_role(installed, paths, release):
    from boxmunge.api.plugin_permissions import enforce
    app, _, _ = installed
    grant = app._invoker._authorization.grants.get('dashboard')
    with pytest.raises(ActionError) as caught:
        enforce(paths, replace(grant, release=release), 'appearance.set', {})
    assert caught.value.code is ErrorCode.FORBIDDEN
