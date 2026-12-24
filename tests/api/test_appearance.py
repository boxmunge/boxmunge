# SPDX-License-Identifier: Apache-2.0
import json
import os

import pytest
import yaml

from boxmunge.api import appearance, root_state
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import make_proof
from boxmunge.api.ui_api import UiService
from boxmunge.health_checks.appearance import check_appearance
from tests.api import test_plugin_authorization as shared

system = shared.system
PLUGIN = shared.PLUGIN


@pytest.fixture(autouse=True)
def theme_owner(monkeypatch):
    monkeypatch.setattr('boxmunge.theme_store.OWNER', os.geteuid())


def observe_only(system, paths, *, role='ui'):
    invoker, auth, _, session, doc = system
    entry = doc['plugins']['dashboard']
    entry['grant'] = {}
    shared.consent(paths, {})
    entry['release'] = {'role': role}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    return invoker, auth, session


def test_observe_reads_without_all_coverage_and_defaults_dark(system, paths):
    invoker, _, _ = observe_only(system, paths)
    assert invoker.invoke('appearance.get', {}, PLUGIN).data == {'theme': 'graphite', 'mode': 'dark'}
    status, doc = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', '/v1/appearance', b'')
    assert status == 200 and doc['data'] == {'theme': 'graphite', 'mode': 'dark'}
    names = {action['name'] for action in invoker.catalog(PLUGIN)}
    assert {'appearance.get', 'appearance.set'} <= names
    assert invoker.invoke('health.get', {}, PLUGIN).data == {'healthy': True, 'exit_code': 0, 'checks': [], 'access_requests_waiting': 0}


def test_ui_writes_with_session_without_project_operate_grant_and_is_audited(system, paths):
    invoker, auth, session = observe_only(system, paths)
    params = {'theme': 'fathom', 'mode': 'auto'}
    result = invoker.invoke('appearance.set', params, PLUGIN,
                            session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert result.data == params and not result.job
    file = paths.config / 'ui-state' / 'appearance.json'
    assert json.loads(root_state.read(file, limit=4096)) == params
    assert file.stat().st_uid == os.getuid() and file.stat().st_mode & 0o777 == 0o600
    assert file.parent.stat().st_mode & 0o777 == 0o700
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    records = [record for record in records if record['action'] == 'appearance.set']
    assert [record['outcome'] for record in records] == ['accepted', 'succeeded']
    assert all(record['principal'] == PLUGIN.id for record in records)
    assert UiService(auth).call('appearance.get', {}) == params


def test_write_refuses_missing_or_revoked_session_and_non_ui_plugin(system, paths):
    invoker, auth, session = observe_only(system, paths)
    params = {'theme': 'sodium', 'mode': 'light'}
    with pytest.raises(ActionError):
        invoker.invoke('appearance.set', params, PLUGIN)
    observe_only(system, paths, role='assistant')
    with pytest.raises(ActionError) as exc:
        invoker.invoke('appearance.set', params, PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert exc.value.code is ErrorCode.FORBIDDEN and 'UI-role' in exc.value.message
    assert 'appearance.set' not in {action['name'] for action in invoker.catalog(PLUGIN)}
    observe_only(system, paths)
    auth.sessions.revoke(session)
    with pytest.raises(ActionError):
        invoker.invoke('appearance.set', params, PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert appearance.read(paths) == {'theme': 'graphite', 'mode': 'dark'}


@pytest.mark.parametrize('params, expected', [
    ({'theme': 'missing', 'mode': 'dark'}, 'graphite, fathom, sodium, phosphor'),
    ({'theme': 'graphite', 'mode': 'missing'}, 'auto, light, dark'),
])
def test_unknown_write_values_list_valid_choices(system, paths, params, expected):
    invoker, _, session = observe_only(system, paths)
    with pytest.raises(ActionError) as exc:
        invoker.invoke('appearance.set', params, PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert exc.value.code is ErrorCode.INVALID_PARAMS and expected in exc.value.message


def test_unknown_custom_theme_is_preserved_for_consumers_and_health_reports_it(paths):
    file = root_state.path(paths, 'appearance.json')
    root_state.write(file, '{"theme":"retired","mode":"auto"}')
    assert appearance.read(paths) == {'theme': 'retired', 'mode': 'auto'}
    health = check_appearance(paths)
    assert health.status == 'error' and 'retired' in health.detail and 'theme list' in health.detail
    assert json.loads(root_state.read(file, limit=4096))['theme'] == 'retired'
    from boxmunge.commands.health_cmd import _checks
    assert 'appearance' in {name for name, _ in _checks(paths)}


def test_unset_stored_mode_is_dark(paths):
    root_state.write(root_state.path(paths, 'appearance.json'), '{"theme":"phosphor"}')
    assert appearance.read(paths) == {'theme': 'phosphor', 'mode': 'dark'}


@pytest.mark.parametrize('kind', ['symlink', 'fifo'])
def test_theme_catalog_uses_checked_bundled_source(tmp_path, monkeypatch, kind):
    module = tmp_path / 'boxmunge' / 'api' / 'appearance.py'
    module.parent.mkdir(parents=True)
    module.touch()
    source = module.parent.parent / 'theme_tokens.json'
    if kind == 'symlink':
        target = tmp_path / 'target'
        target.write_text('{"themes":{"evil":{}}}')
        source.symlink_to(target)
    else:
        os.mkfifo(source)
    monkeypatch.setattr(appearance, '__file__', str(module))
    with pytest.raises(OSError):
        appearance.theme_ids()


@pytest.mark.usefixtures('docker_down')
def test_doctor_reports_unknown_stored_theme(paths, capsys):
    from boxmunge.commands.doctor import run_doctor
    root_state.write(root_state.path(paths, 'appearance.json'), '{"theme":"retired"}')
    run_doctor(paths, as_json=True)
    results = json.loads(capsys.readouterr().out)
    entry = next(result for result in results if result['name'] == 'Box appearance')
    assert entry['status'] == 'FAIL' and 'retired' in entry['detail'] and 'theme list' in entry['detail']


def test_gate_renders_root_fallback_for_unknown_stored_theme(system, paths):
    from gate.app import Gate
    from tests.test_gate import KEY, TOKEN, headers
    _, auth, _ = observe_only(system, paths)
    root_state.write(root_state.path(paths, 'appearance.json'), '{"theme":"retired"}')
    def apid(op, params):
        if op == 'themes.list':
            return {'themes': []}
        return UiService(auth).call(op, params)
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    status, _, page = gate.handle('GET', '/login', headers(), b'')
    assert status == 200 and b'data-theme="graphite" data-mode="dark"' in page
    assert 'retired' in check_appearance(paths).detail


def test_write_fails_closed_when_accepted_audit_cannot_be_written(system, paths, monkeypatch):
    from boxmunge.api.audit import AuditError
    invoker, _, session = observe_only(system, paths)
    def unavailable(_):
        raise AuditError('audit storage unavailable')
    monkeypatch.setattr(invoker._audit, 'append', unavailable)
    monkeypatch.setattr('boxmunge.api.invoke.notify', lambda *a, **k: True)
    with pytest.raises(ActionError) as exc:
        invoker.invoke('appearance.set', {'theme': 'sodium', 'mode': 'light'}, PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert exc.value.code is ErrorCode.UNAVAILABLE
    assert appearance.read(paths) == {'theme': 'graphite', 'mode': 'dark'}



@pytest.fixture(params=['malformed', 'wrong_owner'])
def unreadable_appearance(paths, monkeypatch, request):
    file = root_state.path(paths, 'appearance.json')
    root_state.write(file, '{' if request.param == 'malformed' else '{"theme":"fathom","mode":"light"}')
    if request.param == 'wrong_owner':
        # Exercise the real checked reader with another UID on this file's
        # descriptor, without requiring root to chown a test fixture.
        identity = file.stat()
        real_fstat = os.fstat
        def other_owner(fd):
            value = real_fstat(fd)
            if (value.st_dev, value.st_ino) == (identity.st_dev, identity.st_ino):
                fields = list(value)
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)
            return value
        monkeypatch.setattr(root_state.os, 'fstat', other_owner)
    return file


def assert_appearance_repair(detail, file):
    assert str(file) in detail
    assert 'root' in detail and '0600' in detail
    assert str(file.parent) in detail and '0700' in detail
    assert 'repair' in detail.lower() and 'supervisor' in detail.lower()


def test_unreadable_appearance_errors_but_gate_pages_keep_working(system, paths, sock_path, unreadable_appearance):
    from gate.app import Gate
    from gate.client import Apid
    from boxmunge.api.ui_api import GateApiApp
    from tests.api.unix_http import call, serving
    from tests.test_gate import KEY, TOKEN, headers
    invoker, auth, _ = observe_only(system, paths)
    with serving(GateApiApp(invoker.paths, UiService(auth)), sock_path):
        status, result = call(sock_path, 'POST', '/v1/gate/appearance.get', {})
        assert status == 500 and not result['ok']
        assert result['error']['details'] == {'reason': 'appearance_unreadable'}
        assert_appearance_repair(result['error']['message'], unreadable_appearance)
        gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, Apid(str(sock_path)), KEY, TOKEN)
        for target in ('/login', '/enroll/pending', '/approve/pending', '/api/context'):
            status, _, body = gate.handle('GET', target, headers(), b'')
            assert status == 200
            if target == '/api/context':
                assert json.loads(body)['appearance'] == {'theme': 'graphite', 'mode': 'dark'}
            else:
                assert b'data-theme="graphite" data-mode="dark"' in body
    status, result = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', '/v1/appearance', b'')
    assert status == 500 and result['error']['details'] == {'reason': 'appearance_unreadable'}


def test_health_warns_with_repair_details_without_triggering_rollback(paths, unreadable_appearance):
    from boxmunge.commands.health_cmd import HealthReport
    health = check_appearance(paths)
    assert health.status == 'warn'
    assert HealthReport([health]).exit_code == 1
    assert_appearance_repair(health.detail, unreadable_appearance)


@pytest.mark.usefixtures('docker_down')
def test_doctor_fails_on_unreadable_appearance(paths, unreadable_appearance, capsys):
    from boxmunge.commands.doctor import run_doctor
    assert run_doctor(paths, as_json=True) == 1
    entry = next(item for item in json.loads(capsys.readouterr().out) if item['name'] == 'Box appearance')
    assert entry['status'] == 'FAIL'
    assert_appearance_repair(entry['detail'], unreadable_appearance)


@pytest.mark.usefixtures('docker_down')
def test_non_root_permission_denial_is_skipped_and_doctor_still_passes(paths, monkeypatch, capsys):
    from types import SimpleNamespace
    from boxmunge.commands import doctor, health_cmd
    from boxmunge.api.root_state import read as read_state
    # All unrelated probes describe a healthy box. Neither command is mocked;
    # the real appearance reader encounters the deploy user's permission denial.
    paths.config_file.write_text('hostname: box.example.com\n')
    # Root's tick has written a current record that does not cover appearance.
    from boxmunge import root_health
    monkeypatch.setattr(root_health, 'TRUSTED_UID', os.getuid())
    root_health.write_record(paths, [])
    root_state.write(root_state.path(paths, 'appearance.json'), '{"theme":"fathom","mode":"light"}')
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    def denied(file, **kwargs):
        if file.name == 'appearance.json':
            raise PermissionError(13, 'Permission denied', str(file))
        return read_state(file, **kwargs)
    monkeypatch.setattr(root_state, 'read', denied)
    monkeypatch.setattr(health_cmd, '_checks', lambda p: [
        ('docker', lambda: health_cmd.HealthCheck('docker', 'ok', 'Running')),
        ('appearance', lambda: check_appearance(p))])
    assert health_cmd.run_health(paths, as_json=True) == 0
    report = json.loads(capsys.readouterr().out)
    entry = next(item for item in report['checks'] if item['name'] == 'appearance')
    assert entry['status'] == 'skip' and 'needs root' in entry['detail']
    monkeypatch.setattr(doctor.shutil, 'which', lambda _: '/usr/bin/docker')
    monkeypatch.setattr('boxmunge.compose_version.compose_version_problem', lambda: None)
    monkeypatch.setattr('boxmunge.engine_version.engine_version_problem', lambda: None)
    monkeypatch.setattr('boxmunge.system_container.connect', lambda _: None)
    monkeypatch.setattr('boxmunge.system_container.stale_image', lambda _: None)
    monkeypatch.setattr('boxmunge.compose_inventory.running_inventory',
                        lambda _: SimpleNamespace(is_running=lambda *a: True))
    monkeypatch.setattr('boxmunge.commands.mcp_serve_cmd.mcp_import_error', lambda: None)
    monkeypatch.setattr('boxmunge.health_checks.userns.check_docker_userns',
                        lambda _: health_cmd.HealthCheck('docker-userns', 'ok', 'Remapped'))
    monkeypatch.setattr(doctor.subprocess, 'run',
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout='active\n', stderr=''))
    assert doctor.run_doctor(paths, as_json=True) == 0
    rows = json.loads(capsys.readouterr().out)
    entry = next(item for item in rows if item['name'] == 'Box appearance')
    # Root's health record answers for deploy; this one does not hold it.
    assert entry['status'] == 'INFO' and "root's health record" in entry['detail']
    assert 'sudo' not in entry['detail']


def test_root_permission_denial_remains_a_repairable_state_warning(paths, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    def denied(*args, **kwargs):
        raise PermissionError(13, 'Permission denied')
    monkeypatch.setattr(root_state, 'read', denied)
    with pytest.raises(appearance.AppearanceUnreadable):
        appearance.read(paths)
    health = check_appearance(paths)
    assert health.status == 'warn'
    assert_appearance_repair(health.detail, paths.config / 'ui-state' / 'appearance.json')


def test_selecting_a_theme_removed_meanwhile_says_it_is_not_installed(paths, monkeypatch):
    from contextlib import contextmanager
    from boxmunge import theme_store

    @contextmanager
    def locked(_paths):
        yield paths.root

    def vanished(_parent, theme):
        raise FileNotFoundError(2, 'No such file or directory', theme)
    monkeypatch.setattr(theme_store, 'locked', locked)
    monkeypatch.setattr(theme_store, 'valid_installed', vanished)
    with pytest.raises(ActionError) as refused:
        appearance.write(paths, {'theme': 'gatey', 'mode': 'dark'})
    assert refused.value.code == ErrorCode.INVALID_PARAMS
    message = str(refused.value)
    assert "Cannot select theme 'gatey': theme is not installed." in message
    assert 'Errno' not in message
