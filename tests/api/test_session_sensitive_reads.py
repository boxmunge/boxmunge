# SPDX-License-Identifier: Apache-2.0
"""Sensitive reads ride the plugin's passkey sign-in session; every change still needs a passkey."""
from dataclasses import replace
import json
import time

import pytest

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import obj
from boxmunge.api.security_ceremony import SECURITY_READS, session_read
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import digest, make_proof
from boxmunge.api.webauthn import decode
from boxmunge.plugin_root_flags import RootFlags
from tests.api import test_plugin_authorization as shared

system = shared.system
READS = {'project.logs': {'project': 'myapp'}, 'security.project': {'project': 'myapp'},
         'security.summary': {}, 'supply_chain.summary': {}, 'supply_chain.project': {'project': 'myapp'}}


def enable(paths, name):
    if name in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', name)
    else:
        RootFlags.set_security(paths, 'dashboard', True)


def disable(paths, name):
    if name in ('project.logs', 'security.project'):
        RootFlags.revoke_sensitive(paths, 'myapp', 'dashboard', name)
    else:
        RootFlags.set_security(paths, 'dashboard', False)


def stub(invoker, name):
    """Replace the handler so the admission, not the data source, is under test."""
    calls = []
    action = invoker._registry.get(name)
    invoker._registry._actions[name] = replace(action, handler=lambda p, c: calls.append(p) or {}, result=obj({}))
    return calls


def proof(session, plugin='dashboard', **kwargs):
    return make_proof(shared.KEY, session, plugin, **kwargs)


def audit(paths, name):
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines() if line.strip()]
    return [record for record in records if record['action'] == name]


def test_every_sensitive_read_and_no_change_is_session_admissible():
    assert SECURITY_READS == set(READS)
    assert 'sessions.end' not in SECURITY_READS
    for name in ('sessions.end', 'project.pause', 'walls.create', 'settings.set_offsite', 'app.action'):
        with pytest.raises(ValueError):
            session_read(None, name, shared.PLUGIN, None, 'proof')


@pytest.mark.parametrize('name', sorted(READS))
def test_fresh_proof_admits_read_and_audits_session(system, paths, name):
    invoker, _, _, session, _ = system
    enable(paths, name)
    calls = stub(invoker, name)
    assert invoker.invoke(name, READS[name], shared.PLUGIN, session_proof=proof(session)).data == {}
    assert calls == [READS[name]]
    records = audit(paths, name)
    assert [record['outcome'] for record in records] == ['accepted', 'succeeded']
    for record in records:
        assert record['principal'] == 'plugin:dashboard'
        assert record['params'] == {**READS[name], '_ui_session': digest(session)}


@pytest.mark.parametrize('name', ['project.logs', 'security.summary'])
def test_each_read_needs_its_own_fresh_live_proof(system, paths, name, monkeypatch):
    invoker, auth, _, session, _ = system
    enable(paths, name)
    calls = stub(invoker, name)

    def refused(code, **kwargs):
        with pytest.raises(ActionError) as caught:
            invoker.invoke(name, READS[name], shared.PLUGIN, **kwargs)
        assert caught.value.code is code, caught.value.message

    refused(ErrorCode.APPROVAL_REQUIRED)
    used = proof(session)
    invoker.invoke(name, READS[name], shared.PLUGIN, session_proof=used)
    refused(ErrorCode.APPROVAL_INVALID, session_proof=used)
    refused(ErrorCode.APPROVAL_INVALID, session_proof=proof(session, 'other'))
    refused(ErrorCode.APPROVAL_INVALID, session_proof=proof(session, now=int(time.time()) - 61))
    refused(ErrorCode.APPROVAL_INVALID, session_proof=proof('not-a-session'))
    refused(ErrorCode.APPROVAL_INVALID, session_proof=used[:-2] + ('AA' if not used.endswith('AA') else 'BB'))
    # A session signed in on another UI host does not unlock this plugin's reads.
    code = auth.sessions.issue_code('credential', 'other.example.com', '0' * 64)
    elsewhere = auth.sessions.exchange(code, 'other.example.com', '0' * 64)
    refused(ErrorCode.APPROVAL_INVALID, session_proof=proof(elsewhere))
    # Passkey removal ends every session it signed in.
    monkeypatch.setattr(auth.sessions, 'credential_active', lambda _: False)
    refused(ErrorCode.APPROVAL_INVALID, session_proof=proof(session))
    assert len(calls) == 1


@pytest.mark.parametrize('end', ['sign-out', 'session-end'])
def test_sign_out_or_session_end_ends_the_unlock(system, paths, end):
    invoker, auth, _, session, _ = system
    enable(paths, 'project.logs')
    stub(invoker, 'project.logs')
    invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, session_proof=proof(session))
    if end == 'sign-out':
        auth.sessions.revoke(session)
    else:
        auth.sessions.end(digest(session))
    with pytest.raises(ActionError) as caught:
        invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, session_proof=proof(session))
    assert caught.value.code is ErrorCode.APPROVAL_INVALID


@pytest.mark.parametrize('name', ['project.logs', 'security.project', 'security.summary', 'supply_chain.project'])
def test_grant_and_root_flag_are_checked_on_every_read_before_the_proof(system, paths, name, monkeypatch):
    invoker, auth, _, session, _ = system
    calls = stub(invoker, name)
    with pytest.raises(ActionError) as caught:
        invoker.invoke(name, READS[name], shared.PLUGIN, session_proof=proof(session))
    assert caught.value.code is ErrorCode.FORBIDDEN
    enable(paths, name)
    invoker.invoke(name, READS[name], shared.PLUGIN, session_proof=proof(session))
    disable(paths, name)
    monkeypatch.setattr(auth.sessions, 'consume', lambda *a, **k: pytest.fail('refused read consumed a proof'))
    with pytest.raises(ActionError) as caught:
        invoker.invoke(name, READS[name], shared.PLUGIN, session_proof=proof(session))
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert len(calls) == 1


def test_grant_narrowed_during_the_read_withholds_the_result(system, paths):
    invoker, _, _, session, _ = system
    enable(paths, 'project.logs')
    action = invoker._registry.get('project.logs')
    invoker._registry._actions['project.logs'] = replace(
        action, handler=lambda p, c: disable(paths, 'project.logs') or {}, result=obj({}))
    with pytest.raises(ActionError) as caught:
        invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, session_proof=proof(session))
    assert caught.value.code is ErrorCode.FORBIDDEN


def test_per_read_passkey_approval_still_works_and_is_audited(system, paths):
    invoker, auth, device, session, _ = system
    enable(paths, 'project.logs')
    stub(invoker, 'project.logs')
    request = auth.ceremonies.request_approval(shared.PLUGIN, 'project.logs', READS['project.logs'])
    pending = auth.ceremonies.pending(request['approval_id'], 'approve')
    auth.ceremonies.complete(pending['id'], 'approve', device.response(decode(pending['challenge']), counter=2))
    invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, approval={'approval_id': pending['id']})
    assert audit(paths, 'project.logs')[-1]['params']['_passkey']
    with pytest.raises(ActionError) as caught:
        invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, approval={'approval_id': pending['id']})
    assert caught.value.code is ErrorCode.APPROVAL_INVALID


@pytest.mark.parametrize('name,params', [
    ('sessions.end', None),
    ('project.pause', {'project': 'myapp'}),
    ('walls.create', {'layout': 'office', 'label': 'Office TV'}),
    ('settings.clear_alerts', {}),
])
def test_changes_still_need_a_fresh_passkey_with_a_live_session(system, paths, name, params, monkeypatch):
    import yaml
    invoker, auth, _, session, doc = system
    # UI role, security flag and every sensitive read on: only the passkey is missing.
    doc['plugins']['dashboard']['release'] = {'role': 'ui'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    RootFlags.set_security(paths, 'dashboard', True)
    for read in ('project.logs', 'security.project'):
        enable(paths, read)
    monkeypatch.setattr(auth.sessions, 'consume', lambda *a, **k: pytest.fail('a change was admitted on the session'))
    params = {'id': digest(session)} if params is None else params
    with pytest.raises(ActionError) as caught:
        invoker.invoke(name, params, shared.PLUGIN, session_proof=proof(session))
    assert caught.value.code is ErrorCode.APPROVAL_REQUIRED, caught.value.message
    assert not list(paths.jobs_queue.glob('*.json'))


def view(app, path, body):
    return app.handle('POST', path, json.dumps(body).encode() if isinstance(body, dict) else body)


@pytest.mark.parametrize('name', ['sessions', 'passkeys', 'signins', 'audit'])
def test_security_view_reads_on_session_and_audits_each_read(system, paths, name):
    invoker, _, _, session, _ = system
    RootFlags.set_security(paths, 'dashboard', True)
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    status, result = view(app, '/v1/security/' + name, {'session_proof': proof(session)})
    assert status == 200, result
    records = audit(paths, 'security.summary')
    assert [record['outcome'] for record in records] == ['accepted', 'succeeded']
    assert records[-1]['params'] == {'view': name, '_ui_session': digest(session)}


def test_security_view_session_contract(system, paths, monkeypatch):
    invoker, auth, _, session, _ = system
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    with monkeypatch.context() as patched:
        patched.setattr(auth.sessions, 'consume', lambda *a, **k: pytest.fail('flag-off view consumed a proof'))
        assert view(app, '/v1/security/audit', {'session_proof': proof(session)})[0] == 403
    RootFlags.set_security(paths, 'dashboard', True)
    used = proof(session)
    status, page = view(app, '/v1/security/audit?limit=1', {'session_proof': used})
    assert status == 200 and len(page['data']['entries']) == 1
    assert view(app, '/v1/security/audit', {'session_proof': used})[0] == 401
    assert view(app, '/v1/security/audit', {})[1]['error']['code'] == 'approval_required'
    assert app.handle('GET', '/v1/security/audit', None)[1]['error']['code'] == 'approval_required'
    assert view(app, '/v1/security/audit', {'session_proof': proof(session), 'extra': 1})[0] == 422
    assert view(app, '/v1/security/audit', b'not json')[0] == 422
    assert view(app, '/v1/security/audit?approval_id=' + '0' * 26, {'session_proof': proof(session)})[0] == 422
    assert view(app, '/v1/security/passkeys?limit=1', {'session_proof': proof(session)})[0] == 404
    assert app.handle('PUT', '/v1/security/audit', b'{}')[0] == 403
    auth.sessions.revoke(session)
    assert view(app, '/v1/security/audit', {'session_proof': proof(session)})[0] == 401


@pytest.mark.parametrize('enabled', [False, True])
def test_catalog_shows_which_sensitive_reads_are_available(system, paths, enabled):
    invoker, _, _, _, _ = system
    if enabled:
        RootFlags.grant_sensitive(paths, 'myapp', 'dashboard', 'project.logs')
        RootFlags.set_security(paths, 'dashboard', True)
    entries = {entry['name']: entry for entry in invoker.catalog(shared.PLUGIN)}
    assert ('project.logs' in entries) is enabled and ('security.summary' in entries) is enabled
    assert 'security.project' not in entries
    if enabled:
        assert entries['project.logs']['project_tiers'] == {'myapp': 'observe'}


def test_refused_view_admissions_are_audited(system, paths):
    invoker, _, _, session, _ = system
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    assert view(app, '/v1/security/audit', {'session_proof': proof(session)})[0] == 403
    RootFlags.set_security(paths, 'dashboard', True)
    used = proof(session)
    assert view(app, '/v1/security/sessions', {'session_proof': used})[0] == 200
    assert view(app, '/v1/security/sessions', {'session_proof': used})[0] == 401
    assert view(app, '/v1/security/sessions', {})[0] == 401
    refused = [record for record in audit(paths, 'security.summary') if record['outcome'] == 'refused']
    assert [record['code'] for record in refused] == ['forbidden', 'approval_invalid', 'approval_required']
    assert used not in paths.audit_log.read_text()


def test_unexpected_view_failure_records_only_the_exception_type(system, paths, monkeypatch):
    invoker, _, _, session, _ = system
    RootFlags.set_security(paths, 'dashboard', True)

    def boom(*args, **kwargs):
        raise RuntimeError('secret log text')
    monkeypatch.setattr('boxmunge.api.security_views.log_page', boom)
    app = ApiApp(invoker, shared.PLUGIN, mode='installed')
    assert view(app, '/v1/security/audit', {'session_proof': proof(session)})[0] == 500
    failed = audit(paths, 'security.summary')[-1]
    assert failed['outcome'] == 'failed' and failed['message'] == 'internal error: RuntimeError'
    assert 'secret log text' not in paths.audit_log.read_text()


def test_unexpected_read_failure_records_only_the_exception_type(system, paths):
    invoker, _, _, session, _ = system
    enable(paths, 'project.logs')

    def boom(params, ctx):
        raise RuntimeError('container said: password=hunter2')
    action = invoker._registry.get('project.logs')
    invoker._registry._actions['project.logs'] = replace(action, handler=boom)
    with pytest.raises(RuntimeError):
        invoker.invoke('project.logs', READS['project.logs'], shared.PLUGIN, session_proof=proof(session))
    assert audit(paths, 'project.logs')[-1]['message'] == 'internal error: RuntimeError'
    assert 'hunter2' not in paths.audit_log.read_text()
