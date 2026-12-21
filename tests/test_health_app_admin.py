# SPDX-License-Identifier: Apache-2.0
from boxmunge.health_checks.app_admin import UNIT, check_app_admin
from boxmunge.health_checks.jobs_runner import ShowFailed


def test_failed_unit_is_an_error_with_the_fix(paths):
    check = check_app_admin(paths, show=lambda: {UNIT: {'ActiveState': 'failed', 'Result': 'exit-code'}})
    assert check.status == 'error' and 'boxmunge-app-admin.service failed (exit-code)' in check.detail
    assert 'reset-failed' in check.detail and 'ui app-keys heal' in check.detail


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


def test_inactive_worker_socket_with_app_keys_warns_with_start_command(paths, monkeypatch):
    monkeypatch.setattr('os.geteuid', lambda: 0)
    (paths.config / 'app-keys').mkdir(parents=True)
    (paths.config / 'app-keys' / 'myapp.key').write_text('k')
    check = check_app_admin(paths, show=lambda: {
        UNIT: {'ActiveState': 'active'}, 'boxmunge-apid-worker.socket': {'ActiveState': 'inactive'}})
    assert check.status == 'warn'
    assert 'sudo systemctl start boxmunge-apid-worker.socket' in check.detail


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
