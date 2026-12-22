# SPDX-License-Identifier: Apache-2.0
"""Status screens use separate secrets and single-use passkey approvals."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError
from boxmunge.api.risk import Risk
from boxmunge.api.sessions import make_proof
from boxmunge.api.webauthn import decode, VerificationError
from tests.api import test_plugin_authorization as shared

system = shared.system
PARAMS = {'layout': 'office', 'label': 'Office TV', 'days': 30}


@pytest.fixture(autouse=True)
def screen_keys(paths):
    paths.audit_log.touch()
    key = paths.config / 'ui-proof.key'
    key.write_bytes(b's'*32)
    key.chmod(0o600)


@pytest.fixture
def screens(system, paths):
    invoker, auth, device, session, doc = system
    doc['plugins']['dashboard']['release'] = {'role': 'ui'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    return system


def approval(system, name='walls.create', params=None, *, principal=shared.PLUGIN):
    _, auth, device, _, _ = system
    result = auth.ceremonies.request_approval(principal, name, params or PARAMS)
    pending = auth.ceremonies.pending(result['approval_id'], 'approve')
    counter = getattr(device, '_screen_counter', 1) + 1
    device._screen_counter = counter
    auth.ceremonies.complete(pending['id'], 'approve', device.response(decode(pending['challenge']), counter=counter))
    return {'approval_id': pending['id']}


def create(system):
    return system[0].invoke('walls.create', PARAMS, shared.PLUGIN, approval=approval(system)).data


def store(paths):
    from boxmunge.api.wall_sessions import WallSessions
    return WallSessions(paths, credential_active=lambda _: True)


def test_policy_tables_and_inline_single_use(screens, paths):
    invoker = screens[0]
    from boxmunge.api.security_ceremony import WALL_OPERATIONS, INLINE_CEREMONIES
    from boxmunge.api.plans import PLUGIN_READY
    from boxmunge.plugin_policy import UI_ROLE_OPERATIONS, BOX_WIDE_ACTIONS
    assert WALL_OPERATIONS == {'walls.create', 'walls.extend', 'walls.allow', 'walls.link', 'walls.end'}
    for name in WALL_OPERATIONS:
        action = invoker._registry.get(name)
        assert action.tier is Tier.OPERATE and action.risk is Risk.HIGH and not action.job
        assert name in INLINE_CEREMONIES & PLUGIN_READY & BOX_WIDE_ACTIONS
        assert UI_ROLE_OPERATIONS[name] == 'ui'
    approved = approval(screens)
    result = invoker.invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
    assert not result.job
    with pytest.raises(ActionError):
        invoker.invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
    assert len(store(paths).listing()) == 1


def test_two_concurrent_uses_create_one(screens, paths):
    approved = approval(screens)
    def call(_):
        try:
            return screens[0].invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
        except ActionError:
            return None
    with ThreadPoolExecutor(2) as pool:
        assert sum(r is not None for r in pool.map(call, range(2))) == 1
    assert len(store(paths).listing()) == 1


def test_session_proof_alone_and_other_params_refused(screens, paths):
    invoker, _, _, session, _ = screens
    with pytest.raises(ActionError):
        invoker.invoke('walls.create', PARAMS, shared.PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    approved = approval(screens)
    with pytest.raises(ActionError):
        invoker.invoke('walls.create', {**PARAMS, 'label': 'Different'}, shared.PLUGIN, approval=approved)
    assert store(paths).listing() == []


def test_no_ui_role_refused(system):
    with pytest.raises((ActionError, VerificationError), match='UI-role'):
        approval(system)


def test_plan_is_canonical_and_support_is_written_first(screens, paths, monkeypatch):
    from boxmunge.api.plan_text import describe
    from boxmunge.api import plugin_wall
    approved = approval(screens)
    pending = screens[1].ceremonies.pending(approved['approval_id'], 'approve')
    payload = pending['payload']
    text = describe(payload['action'], payload['params'], payload['plan'])
    assert 'ui.example.com' in text and "'Office TV'" in text
    assert 'turns on status screens for dashboard' in text
    assert 'walls.' not in text and 'wall' not in text.lower()
    from boxmunge.api import wall_sessions
    write = wall_sessions.WallSessions._write
    def checked(self, doc):
        assert plugin_wall.read(paths, 'dashboard') == 'on'
        assert plugin_wall.path(paths, 'dashboard').stat().st_mode & 0o777 == 0o600
        return write(self, doc)
    monkeypatch.setattr(wall_sessions.WallSessions, '_write', checked)
    screens[0].invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)


def test_denied_including_off_after_approval(screens, paths):
    from boxmunge.api import plugin_wall
    approved = approval(screens)
    plugin_wall.set_support(paths, 'dashboard', False)
    with pytest.raises((ActionError, VerificationError), match='switched status screens off'):
        screens[0].invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
    with pytest.raises((ActionError, VerificationError), match='switched status screens off'):
        approval(screens)
    assert store(paths).listing() == []
    plugin_wall.set_support(paths, 'dashboard', True)
    assert create(screens)['id']


def test_other_host_cannot_extend_or_end(screens, paths):
    record = create(screens)
    doc = screens[-1]
    doc['plugins']['dashboard']['host'] = 'other.example.com'
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    for name in ('walls.extend', 'walls.end'):
        params = {'id': record['id'], **({'days': 30} if name.endswith('extend') else {})}
        with pytest.raises((ActionError, VerificationError)):
            approved = approval(screens, name, params)
            screens[0].invoke(name, params, shared.PLUGIN, approval=approved)
    assert len(store(paths).listing()) == 1


@pytest.mark.parametrize('label', ['', '   ', ' \t\n ', 'x'*41, ' '+'x'*41+' ', 5, None, ['Office'], 'bad\nlabel', 'bad\u202elabel', 'bad\x00label'])
def test_bad_labels_refused(screens, label):
    with pytest.raises((ActionError, VerificationError)):
        approval(screens, params={**PARAMS, 'label': label})


def test_label_trimmed_in_plan_and_storage(screens, paths):
    invoker, auth, _, _, _ = screens
    padded = {**PARAMS, 'label': '  Office TV \n'}
    requested = auth.ceremonies.request_approval(shared.PLUGIN, 'walls.create', padded)
    from boxmunge.api.plan_text import describe
    payload = auth.ceremonies.pending(requested['approval_id'], 'approve')['payload']
    assert payload['params']['label'] == 'Office TV'
    assert "label 'Office TV'" in describe('walls.create', payload['params'], payload['plan'])
    approved = approval(screens, params=padded)
    invoker.invoke('walls.create', padded, shared.PLUGIN, approval=approved)
    assert [row['label'] for row in store(paths).listing()] == ['Office TV']


def test_label_at_limit_accepted(screens, paths):
    params = {**PARAMS, 'label': 'x'*40}
    screens[0].invoke('walls.create', params, shared.PLUGIN, approval=approval(screens, params=params))
    assert store(paths).listing()[0]['label'] == 'x'*40


def test_client_cannot_choose_host_or_support(screens):
    for extra in ({'host': 'evil.example.com'}, {'turn_on': False}):
        with pytest.raises((ActionError, VerificationError)):
            approval(screens, params={**PARAMS, **extra})


def test_store_exchange_revocation_and_owner_proof_isolation(screens, paths):
    result = create(screens)
    code = parse_qs(urlsplit(result['url']).query)['code'][0]
    walls = store(paths)
    with pytest.raises(VerificationError):
        walls.exchange(code, 'other.example.com', '203.0.113.9')
    secret = walls.exchange(code, 'ui.example.com', '203.0.113.9')
    with pytest.raises(VerificationError):
        walls.exchange(code, 'ui.example.com', '203.0.113.9')
    assert walls.check(secret, 'ui.example.com', '203.0.113.9')['layout'] == 'office'
    with pytest.raises(VerificationError):
        screens[1].sessions.touch(secret, 'ui.example.com')
    with pytest.raises(VerificationError):
        screens[1].sessions.consume(make_proof(shared.KEY, secret, 'dashboard'), 'dashboard')
    walls.revoke(result['id'], reason='root')
    with pytest.raises(VerificationError):
        walls.check(secret, 'ui.example.com', '203.0.113.9')
    text = paths.audit_log.read_text()
    assert secret not in text and code not in text
    assert 'ui.wall_create' in text and 'ui.wall_exchange' in text and 'ui.wall_end' in text


def test_lifetimes_idle_throttling_and_capacity(paths):
    from boxmunge.api.wall_sessions import WallSessions, DAY
    now = [1000]
    walls = WallSessions(paths, credential_active=lambda _: True, clock=lambda: now[0], binding_active=lambda _: True)
    first = walls.create('key', 'ui.example.com', 'office', None, 'Office', 90, plugin='dashboard')
    secret = walls.exchange(first['code'], 'ui.example.com', '203.0.113.9')
    before = walls.file.read_bytes()
    now[0] += 30
    walls.check(secret, 'ui.example.com', '203.0.113.9')
    assert walls.file.read_bytes() == before
    now[0] += 31
    walls.check(secret, 'ui.example.com', '203.0.113.9')
    assert walls.file.read_bytes() != before
    with pytest.raises(VerificationError):
        walls.extend(first['id'], 91)
    assert walls.extend(first['id'], 90)['expires'] == now[0] + 90 * DAY
    now[0] += 14 * DAY + 1
    with pytest.raises(VerificationError):
        walls.extend(first['id'], 30)
    for _ in range(16):
        walls.create('key', 'ui.example.com', 'office', None, 'Office', 7, plugin='dashboard')
    with pytest.raises(VerificationError):
        walls.create('key', 'ui.example.com', 'office', None, 'Office', 7, plugin='dashboard')


def test_expired_ended_and_passkey_removed_cannot_revive(paths):
    from boxmunge.api.wall_sessions import WallSessions, DAY
    now, active = [1000], [True]
    walls = WallSessions(paths, credential_active=lambda _: active[0], clock=lambda: now[0], binding_active=lambda _: True)
    record = walls.create('key', 'ui.example.com', 'office', None, 'Office', 7, plugin='dashboard')
    secret = walls.exchange(record['code'], 'ui.example.com', '203.0.113.9')
    now[0] += 7 * DAY
    with pytest.raises(VerificationError):
        walls.extend(record['id'], 7)
    record = walls.create('key', 'ui.example.com', 'office', None, 'Office', 7, plugin='dashboard')
    active[0] = False
    with pytest.raises(VerificationError):
        walls.exchange(record['code'], 'ui.example.com', '203.0.113.9')
    assert walls.listing() == []
    with pytest.raises(VerificationError):
        walls.check(secret, 'ui.example.com', '203.0.113.9')


def test_stash_restore_and_layout_replacement_do_not_resurrect_revoked_binding(screens, paths):
    # The real stash's configured file selection is exercised separately below.
    from boxmunge.stash import create_stash, restore_stash
    result = create(screens)
    walls = store(paths)
    archive = create_stash(paths).path
    code = parse_qs(urlsplit(result['url']).query)['code'][0]
    secret = walls.exchange(code, 'ui.example.com', '203.0.113.9')
    layout = paths.project_dir('myapp') / 'layouts/office.json'
    layout.parent.mkdir()
    layout.write_text('{"id":"office"}')
    saved = layout.read_bytes()
    walls.revoke(result['id'], reason='root')
    layout.write_bytes(saved)
    restore_stash(paths, archive)
    # A fresh daemon after a project-data restore still reads the deleted binding.
    with pytest.raises(VerificationError):
        store(paths).check(secret, 'ui.example.com', '203.0.113.9')


def test_gate_service_checks_support_and_passkey_on_every_request(screens, paths):
    from boxmunge.api.ui_api import UiService
    from boxmunge.api import plugin_wall
    from boxmunge.api.passkeys import PasskeyStore
    result = create(screens)
    code = parse_qs(urlsplit(result['url']).query)['code'][0]
    service = UiService(screens[1])
    secret = service.call('wall.exchange', {'host': 'ui.example.com', 'code': code, 'address': '203.0.113.9'})['session']
    expires = datetime.fromtimestamp(store(paths).get(result['id'])['expires'], timezone.utc)
    assert service.call('wall.check', {'host': 'ui.example.com', 'session': secret, 'address': '203.0.113.9'}) == {
        'plugin': 'dashboard', 'layout': 'office', 'project': None,
        'expires': expires.isoformat().replace('+00:00', 'Z')}
    plugin_wall.set_support(paths, 'dashboard', False)
    with pytest.raises(VerificationError):
        service.call('wall.check', {'host': 'ui.example.com', 'session': secret, 'address': '203.0.113.9'})
    plugin_wall.set_support(paths, 'dashboard', True)
    result = create(screens)
    code = parse_qs(urlsplit(result['url']).query)['code'][0]
    secret = service.call('wall.exchange', {'host': 'ui.example.com', 'code': code, 'address': '203.0.113.9'})['session']
    keys = PasskeyStore(paths)
    key = keys.listing_for_gate()[0]['credential_id']
    keys.remove(Principal.operator(), key)
    with pytest.raises(VerificationError):
        service.call('wall.check', {'host': 'ui.example.com', 'session': secret, 'address': '203.0.113.9'})
    assert store(paths).listing() == []


def test_project_permission_is_checked_in_status_screen_code(screens, paths):
    # UI-role access must not skip the separate project.get ceiling.
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text('version: 1\nplatform_reads: [status.get]\n')
    policy.chmod(0o644)
    with pytest.raises(ActionError):
        approval(screens, params={**PARAMS, 'project': 'myapp'})


def test_expired_pairing_link_is_refused_without_storing_bearers(paths):
    from boxmunge.api.wall_sessions import WallSessions
    now = [1000]
    walls = WallSessions(paths, credential_active=lambda _: True, clock=lambda: now[0], binding_active=lambda _: True)
    result = walls.create('key', 'ui.example.com', 'office', None, 'Office', 30, plugin='dashboard')
    raw = walls.file.read_text()
    assert result['code'] not in raw and walls._secret(result['code']) not in raw
    now[0] += 601
    with pytest.raises(VerificationError):
        walls.exchange(result['code'], 'ui.example.com', '203.0.113.9')


def test_health_states_and_unreadable_store(screens, paths, monkeypatch):
    import os
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    from boxmunge.health_checks.walls import check_walls
    from boxmunge import ui_config
    monkeypatch.setattr(ui_config, 'configured', lambda _: False)
    assert check_walls(paths).status == 'skip'
    monkeypatch.setattr(ui_config, 'configured', lambda _: True)
    assert check_walls(paths).status == 'ok'
    result = create(screens)
    assert 'Office TV' in check_walls(paths).detail
    walls = store(paths)
    doc = walls._read()
    doc['walls'][result['id']]['expires'] = int(walls.clock())+2*86400
    walls._write(doc)
    assert check_walls(paths).status == 'warn'
    doc['walls'][result['id']]['seen'] -= 2*86400
    doc['walls'][result['id']]['created'] -= 2*86400
    doc['walls'][result['id']]['expires'] += 10*86400
    walls._write(doc)
    assert check_walls(paths).status == 'warn'
    walls.file.write_text('broken')
    check = check_walls(paths)
    assert check.status == 'error' and str(walls.file) in check.detail and 'ui walls list' in check.detail


def test_root_tools_use_same_store(screens, paths):
    from boxmunge.api.wall_operator import call
    credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    result = call(paths, 'walls.create', json.dumps({'plugin': 'dashboard', 'credential': credential, **PARAMS}))
    assert call(paths, 'walls.list', '')['walls'][0]['id'] == result['id']
    call(paths, 'walls.extend', json.dumps({'id': result['id'], 'days': 90}))
    call(paths, 'walls.revoke', result['id'])
    assert call(paths, 'walls.list', '') == {'walls': []}


def test_end_all_is_host_scoped_and_keeps_support_and_owner_session(screens, paths):
    from boxmunge.api import plugin_wall
    create(screens)
    store(paths).create('credential', 'other.example.com', 'office', None, 'Other', 7, plugin='other')
    screens[0].invoke('walls.end', {'id': 'all'}, shared.PLUGIN,
                      approval=approval(screens, 'walls.end', {'id': 'all'}))
    assert [r['host'] for r in store(paths).listing()] == ['other.example.com']
    assert plugin_wall.read(paths, 'dashboard') == 'on'
    assert screens[1].sessions.touch(screens[3], 'ui.example.com')


def test_plugin_removal_deletes_support_and_sessions(paths, monkeypatch):
    from tests.test_plugin_lifecycle import manager, install
    # Exercise the real manager's remove path with its existing fake backend.
    manager = manager.__wrapped__(paths, monkeypatch)
    install(manager)
    from boxmunge.api import plugin_wall
    plugin_wall.set_support(paths, 'dashboard', True)
    walls = store(paths)
    record = walls.create('key', 'ui.example.com', 'office', None, 'Office', 30, plugin='dashboard')
    secret = walls.exchange(record['code'], 'ui.example.com', '203.0.113.9')
    manager.remove('dashboard')
    assert not plugin_wall.path(paths, 'dashboard').exists()
    with pytest.raises(VerificationError):
        walls.check(secret, 'ui.example.com', '203.0.113.9')


def test_real_stash_selection_excludes_private_ui_state(screens, paths):
    from boxmunge.stash import _stash_set
    create(screens)
    assert not any('ui-state' in str(path) or 'plugin-runtime' in str(path) for path, _ in _stash_set(paths))


def test_plugin_removal_racing_creation_leaves_no_binding(screens, paths, monkeypatch):
    import os
    import threading
    from boxmunge.api import wall_operations
    from boxmunge.plugin_lifecycle import PluginManager
    from boxmunge.plugin_store import PluginStore
    from tests.test_plugin_lifecycle import Backend
    approved = approval(screens)
    entered, release = threading.Event(), threading.Event()
    canonical = wall_operations._canonical_params
    def paused(*args, **kwargs):
        result = canonical(*args, **kwargs)
        entered.set()
        assert release.wait(3)
        return result
    monkeypatch.setattr(wall_operations, '_canonical_params', paused)
    manager = PluginManager(paths, Backend(), store=PluginStore(paths, owner=os.getuid()))
    def create_once():
        try:
            screens[0].invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
        except ActionError:
            pass
    # Both approval checking and execution canonicalize; pause only execution.
    original = screens[1].ceremonies.approved
    def check(*args, **kwargs):
        monkeypatch.setattr(wall_operations, '_canonical_params', canonical)
        try:
            return original(*args, **kwargs)
        finally:
            monkeypatch.setattr(wall_operations, '_canonical_params', paused)
    monkeypatch.setattr(screens[1].ceremonies, 'approved', check)
    with ThreadPoolExecutor(2) as pool:
        creating = pool.submit(create_once)
        assert entered.wait(3)
        removing = pool.submit(manager.remove, 'dashboard')
        # Without registry serialization removal finishes while creation is paused.
        try:
            removing.result(timeout=.2)
        except TimeoutError:
            pass
        finally:
            release.set()
        creating.result(timeout=3)
        removing.result(timeout=3)
    assert store(paths).listing() == []
    from boxmunge.api import plugin_wall
    assert not plugin_wall.path(paths, 'dashboard').exists()


def test_root_cli_commands_and_nonroot_refusals(screens, paths, monkeypatch, capsys):
    import os
    from boxmunge.commands import ui_walls, plugin_cmd
    from boxmunge.api.wall_operator import call
    (paths.config / 'ui.json').write_text('{"version":1,"auth_host":"auth.example.com"}')
    class LocalOperator:
        def walls(self, operation, value=''):
            return call(paths, 'walls.'+operation, value)
    monkeypatch.setattr(ui_walls, 'Operator', LocalOperator)
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    ui_walls.run(['create', 'dashboard', '--layout', 'office', '--label', 'Root screen', '--credential', credential], paths)
    assert 'https://ui.example.com/__boxmunge/wall?code=' in capsys.readouterr().out
    ui_walls.run(['list', '--json'], paths)
    records = json.loads(capsys.readouterr().out)
    ui_walls.run(['extend', records[0]['id'], '--days', '90'], paths)
    ui_walls.run(['revoke', '--all'], paths)
    assert store(paths).listing() == []
    plugin_cmd.run(['wall', 'dashboard', 'off'], paths)
    from boxmunge.api import plugin_wall
    assert plugin_wall.read(paths, 'dashboard') == 'denied'
    plugin_cmd.run(['wall', 'dashboard', 'on'], paths)
    assert plugin_wall.read(paths, 'dashboard') == 'on'
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    for args in (['list'], ['create'], ['revoke', '--all'], ['extend', 'id']):
        with pytest.raises(PermissionError):
            ui_walls.run(args, paths)
    with pytest.raises(PermissionError):
        plugin_cmd.run(['wall', 'dashboard', 'off'], paths)


def test_root_operator_socket_rejects_worker_for_status_screen_tools(screens):
    from types import SimpleNamespace
    from boxmunge.api.root_requests import RootRequests
    service = SimpleNamespace(invoker=screens[0], worker_uid=1000)
    with pytest.raises(ActionError, match='requires root'):
        RootRequests(service).call('operator', {'operation': 'walls.list', 'value': ''}, (1234, 1000, 1000))


def test_http_approval_cannot_be_requested_with_status_screen_proof(screens, paths):
    from boxmunge.api.server import ApiApp
    created = create(screens)
    code = parse_qs(urlsplit(created['url']).query)['code'][0]
    secret = store(paths).exchange(code, 'ui.example.com', '203.0.113.9')
    app = ApiApp(screens[0], shared.PLUGIN, mode='installed')
    proof = make_proof(shared.KEY, secret, 'dashboard')
    for target, payload in (
        ('/v1/session', {'session_proof': proof}),
        ('/v1/approvals', {'action': 'walls.create', 'params': PARAMS, 'session_proof': proof}),
        ('/v1/actions/project.health', {'params': {'project': 'myapp'}, 'session_proof': proof}),
    ):
        status, body = app.handle('POST', target, json.dumps(payload).encode())
        assert status != 200 and not body['ok']


def test_host_change_after_approval_consumption_cannot_rebind_creation(screens, paths, monkeypatch):
    invoker = screens[0]
    approved = approval(screens)
    run = invoker._run
    def changed(action, params, principal, **kwargs):
        screens[-1]['plugins']['dashboard']['host'] = 'other.example.com'
        (paths.config / 'plugins.yml').write_text(yaml.safe_dump(screens[-1]))
        return run(action, params, principal, **kwargs)
    monkeypatch.setattr(invoker, '_run', changed)
    with pytest.raises(ActionError, match='changed'):
        invoker.invoke('walls.create', PARAMS, shared.PLUGIN, approval=approved)
    assert store(paths).listing() == []


def test_record_expiry_reaches_gate_and_changes_after_extension(screens, paths, monkeypatch):
    import gate.app
    monkeypatch.setattr(gate.app, 'SCREEN_CHECK_TTL', 0)  # follow apid's answer on every request
    from boxmunge.api.ui_api import UiService
    from gate.app import Gate
    from gate.security import wall_cookie
    from tests.test_gate_walls import TOKEN, headers
    result = create(screens)
    code = parse_qs(urlsplit(result['url']).query)['code'][0]
    service = UiService(screens[1])
    secret = service.call('wall.exchange', {'host': 'ui.example.com', 'code': code, 'address': '203.0.113.9'})['session']
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}},
                service.call, b'g'*32, TOKEN)
    h = headers()
    h.replace_header('Cookie', wall_cookie(b'g'*32, 'ui.example.com', secret).split(';', 1)[0])
    expiries = []
    for days in [None, 90]:
        if days is not None:
            store(paths).extend(result['id'], days)
        record = store(paths).get(result['id'])
        expected = datetime.fromtimestamp(record['expires'], timezone.utc).isoformat().replace('+00:00', 'Z')
        checked = service.call('wall.check', {'host': 'ui.example.com', 'session': secret, 'address': '203.0.113.9'})
        assert checked == {'layout': record['layout'], 'project': record['project'],
                           'plugin': record['plugin'], 'expires': expected}
        h['X-Boxmunge-Wall-Expires'] = 'spoofed'
        status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
        assert status == 200 and response['X-Boxmunge-Wall-Expires'] == expected
        expiries.append(expected)
    assert expiries[0] != expiries[1]
