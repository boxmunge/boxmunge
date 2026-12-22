# SPDX-License-Identifier: Apache-2.0
from boxmunge.health_checks.app_admin import UNIT, check_app_admin
from boxmunge.health_checks.jobs_runner import ShowFailed


def test_failed_unit_is_pending_while_root_repairs_it_and_names_no_sudo(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 0)
    check = check_app_admin(paths, show=lambda: {UNIT: {'ActiveState': 'failed', 'Result': 'exit-code'}})
    assert check.status == 'warn' and 'boxmunge-app-admin.service failed (exit-code)' in check.detail
    assert 'restarts it every 5 minutes' in check.detail and 'sudo' not in check.detail


def test_failed_unit_asks_for_a_look_once_root_gave_up(paths, monkeypatch):
    from boxmunge import app_admin_heal
    monkeypatch.setattr('os.geteuid', lambda: 0)
    monkeypatch.setattr(app_admin_heal, 'failures', lambda p: 3)
    check = check_app_admin(paths, show=lambda: {UNIT: {'ActiveState': 'failed', 'Result': 'exit-code'}})
    assert check.status == 'error' and 'stopped trying' in check.detail and 'sudo' not in check.detail


def test_active_or_absent_unit_is_ok(paths):
    assert check_app_admin(paths, show=lambda: {UNIT: {'ActiveState': 'active'}}).status == 'ok'
    assert check_app_admin(paths, show=lambda: {}).status == 'ok'


def test_unreadable_state_warns(paths):
    def show():
        raise ShowFailed('no systemd')
    assert check_app_admin(paths, show=show).status == 'warn'


def _failed_socket(paths):
    return check_app_admin(paths, show=lambda: {
        UNIT: {'ActiveState': 'active'},
        'boxmunge-apid-worker.socket': {'ActiveState': 'failed', 'Result': 'resources'}})


def test_non_root_row_names_no_counts_and_points_at_roots_check(paths):
    check = _failed_socket(paths)
    assert check.status == 'warn' and 'tries failed' not in check.detail
    assert "Root's health check reports" in check.detail and 'sudo' not in check.detail


def test_failed_worker_socket_is_pending_while_root_still_retries(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 0)
    check = _failed_socket(paths)
    assert check.status == 'warn'
    assert 'boxmunge-apid-worker.socket failed (resources)' in check.detail
    assert 'restarts it every 5 minutes' in check.detail and 'sudo' not in check.detail


def test_failed_worker_socket_asks_for_action_only_after_healing_gave_up(paths, monkeypatch):
    from boxmunge import worker_heal
    monkeypatch.setattr('os.geteuid', lambda: 0)
    monkeypatch.setattr(worker_heal, 'failures', lambda p: 3)
    check = _failed_socket(paths)
    assert check.status == 'error'
    assert 'stopped trying' in check.detail and 'journalctl -u boxmunge-apid-worker.socket' in check.detail
    assert 'sudo' not in check.detail


def test_probe_includes_worker_socket(monkeypatch):
    from boxmunge.health_checks import app_admin
    from subprocess import CompletedProcess
    calls = []
    monkeypatch.setattr(app_admin.subprocess, 'run', lambda cmd, **kw:
                        calls.append(cmd) or CompletedProcess(cmd, 0,
                            'Id=boxmunge-apid-worker.socket\nActiveState=failed\nResult=resources\n', ''))
    app_admin.unit_state()
    assert 'boxmunge-apid-worker.socket' in calls[0]


def test_inactive_worker_socket_with_app_keys_warns_and_root_starts_it(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 0)
    (paths.config / 'app-keys').mkdir(parents=True)
    (paths.config / 'app-keys' / 'myapp.key').write_text('k')
    check = check_app_admin(paths, show=lambda: {
        UNIT: {'ActiveState': 'active'}, 'boxmunge-apid-worker.socket': {'ActiveState': 'inactive'}})
    assert check.status == 'warn'
    assert 'inactive but app keys are provisioned' in check.detail
    assert 'restarts it every 5 minutes' in check.detail and 'sudo' not in check.detail


def test_inactive_worker_socket_without_app_keys_is_ok(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 0)
    check = check_app_admin(paths, show=lambda: {
        UNIT: {'ActiveState': 'active'}, 'boxmunge-apid-worker.socket': {'ActiveState': 'inactive'}})
    assert check.status == 'ok'


INACTIVE = lambda: {UNIT: {'ActiveState': 'active'}, 'boxmunge-apid-worker.socket': {'ActiveState': 'inactive'}}
SKIP_TEXT = "inactive; app keys can only be inspected as root; root's health timer checks it"


def test_inactive_worker_socket_as_non_root_skips(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 1000)
    check = check_app_admin(paths, show=INACTIVE)
    assert check.status == 'skip' and check.detail == SKIP_TEXT


def test_unreadable_app_keys_directory_skips_not_errors(paths, monkeypatch):
    from pathlib import Path
    monkeypatch.setattr('os.geteuid', lambda: 0)
    (paths.config / 'app-keys').mkdir(parents=True)

    def denied(self):
        raise PermissionError(13, 'Permission denied')
    monkeypatch.setattr(Path, 'iterdir', denied)
    check = check_app_admin(paths, show=INACTIVE)
    assert check.status == 'skip' and check.detail == SKIP_TEXT


def _worker(state, result='success'):
    from boxmunge.health_checks.app_admin import SOCKET, WORKER
    return lambda: {UNIT: {'ActiveState': 'active'}, SOCKET: {'ActiveState': 'active'},
                    WORKER: {'ActiveState': state, 'Result': result}}


def test_stopped_worker_behind_active_socket_warns_usage_is_not_recorded(paths):
    check = check_app_admin(paths, show=_worker('inactive'))
    assert check.status == 'warn' and 'not running' in check.detail and 'usage history' in check.detail
    assert "Root's health check reports" in check.detail and 'sudo' not in check.detail


def test_failed_worker_warns_with_its_result(paths):
    check = check_app_admin(paths, show=_worker('failed', 'exit-code'))
    assert check.status == 'warn' and 'failed (exit-code)' in check.detail
    assert "Root's health check reports" in check.detail and 'sudo' not in check.detail


def test_running_or_starting_worker_is_ok(paths):
    assert check_app_admin(paths, show=_worker('active')).status == 'ok'
    assert check_app_admin(paths, show=_worker('activating')).status == 'ok'


def test_probe_includes_worker_service(monkeypatch):
    from boxmunge.health_checks import app_admin
    from subprocess import CompletedProcess
    calls = []
    monkeypatch.setattr(app_admin.subprocess, 'run', lambda cmd, **kw:
                        calls.append(cmd) or CompletedProcess(cmd, 0, 'Id=boxmunge-apid-worker.service\n', ''))
    app_admin.unit_state()
    assert 'boxmunge-apid-worker.service' in calls[0]


# --- root's repair of the app admin units (app_admin_heal) ---

def test_app_admin_heal_repairs_a_failed_unit_then_stops_after_three_failures(paths, monkeypatch):
    import os
    from boxmunge import app_admin_heal
    from boxmunge.commands import ui_app_keys
    monkeypatch.setattr(os, 'geteuid', lambda: os.getuid())
    monkeypatch.setattr(app_admin_heal, 'get_release_semver', lambda: '0.13.7', raising=False)
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.7')
    monkeypatch.setattr('boxmunge.root_record.dir_ok', lambda paths, create, what: paths.upgrade_root.mkdir(exist_ok=True) or True)
    calls, state = [], {'failed': True}
    monkeypatch.setattr(app_admin_heal, '_systemctl', lambda *a: calls.append(a) or type('R', (), {'returncode': 0})())
    ran = []
    def run_heal(args, p):
        ran.append(args)
        if not healable[0]:
            raise ValueError('no')
        state['failed'] = False
    healable = [False]
    monkeypatch.setattr(ui_app_keys, 'run_app_keys', run_heal)
    show = lambda: {UNIT: {'ActiveState': 'failed' if state['failed'] else 'active'}}
    for expected in (1, 2, 3):
        app_admin_heal.heal(paths, show=show)
        assert app_admin_heal.failures(paths) == expected
    assert app_admin_heal.gave_up(paths) and ran == [['heal']] * 3
    app_admin_heal.heal(paths, show=show)
    assert len(ran) == 3                      # given up: no more tries
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.8')
    healable[0] = True
    app_admin_heal.heal(paths, show=show)     # a new release tries again
    assert app_admin_heal.failures(paths) == 0 and ('reset-failed', UNIT) in calls


def test_app_admin_heal_starts_an_enabled_inactive_socket_with_keys_only(paths, monkeypatch):
    import os
    from boxmunge import app_admin_heal
    from boxmunge.health_checks.app_admin import SOCKET
    monkeypatch.setattr(os, 'geteuid', lambda: os.getuid())
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.7')
    monkeypatch.setattr('boxmunge.root_record.dir_ok', lambda paths, create, what: paths.upgrade_root.mkdir(exist_ok=True) or True)
    monkeypatch.setattr('boxmunge.health_checks.app_admin.has_app_keys', lambda p: True)
    enabled, active, calls = [True], [False], []
    def systemctl(*a):
        calls.append(a)
        if a[0] == 'start':
            active[0] = True
        return type('R', (), {'returncode': 0 if (a[0] != 'is-enabled' or enabled[0]) else 1})()
    monkeypatch.setattr(app_admin_heal, '_systemctl', systemctl)
    show = lambda: {SOCKET: {'ActiveState': 'active' if active[0] else 'inactive'}}
    enabled[0] = False   # ui disable
    app_admin_heal.heal(paths, show=show)
    assert not any(c[0] == 'start' for c in calls)
    enabled[0] = True
    app_admin_heal.heal(paths, show=show)
    assert ('start', SOCKET) in calls and app_admin_heal.failures(paths) == 0
