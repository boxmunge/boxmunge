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
    from boxmunge import app_admin_heal, worker_heal
    monkeypatch.setattr(worker_heal, 'failures', lambda p: 3)
    monkeypatch.setattr(app_admin_heal, 'failures', lambda p: 0)   # the row reads worker_heal's record only
    check = check_app_admin(paths, show=lambda: {
        UNIT: {'ActiveState': 'active'}, 'boxmunge-apid-worker.socket': {'ActiveState': 'inactive'}})
    assert check.status == 'error' and 'stopped trying' in check.detail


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


# --- root's repair of the app admin unit (app_admin_heal) ---

def _heal_box(paths, monkeypatch, *, start_works=True, enabled=True):
    import os
    from boxmunge import app_admin_heal
    monkeypatch.setattr(os, 'geteuid', lambda: os.getuid())
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.7')
    monkeypatch.setattr('boxmunge.root_record.dir_ok', lambda paths, create, what: paths.upgrade_root.mkdir(exist_ok=True) or True)
    box = type('Box', (), {'state': 'failed', 'calls': [], 'start_works': start_works, 'enabled': enabled})()

    def systemctl(*a):
        box.calls.append(a)
        rc = 0
        if a[0] == 'is-enabled':
            rc = 0 if box.enabled else 1
        elif a[0] == 'reset-failed':
            box.state = 'inactive'
        elif a[0] == 'start':
            box.state = 'active' if box.start_works else 'failed'
            rc = 0 if box.start_works else 1
        return type('R', (), {'returncode': rc})()
    monkeypatch.setattr(app_admin_heal, '_systemctl', systemctl)
    box.show = lambda: {UNIT: {'ActiveState': box.state}}
    return app_admin_heal, box


def test_app_admin_heal_resets_and_starts_the_failed_unit(paths, monkeypatch):
    heal, box = _heal_box(paths, monkeypatch)
    heal.heal(paths, show=box.show)
    assert [c[0] for c in box.calls if c[0] != 'is-enabled'] == ['reset-failed', 'start']
    assert box.state == 'active' and heal.failures(paths) == 0


def test_app_admin_heal_failed_start_leaves_the_unit_failed_and_gives_up_after_three(paths, monkeypatch):
    heal, box = _heal_box(paths, monkeypatch, start_works=False)
    for expected in (1, 2, 3):
        heal.heal(paths, show=box.show)
        assert box.state == 'failed' and heal.failures(paths) == expected
    box.calls.clear()
    heal.heal(paths, show=box.show)
    assert not any(c[0] == 'start' for c in box.calls) and heal.gave_up(paths)
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.8')
    box.start_works = True
    heal.heal(paths, show=box.show)     # a new release tries again
    assert heal.failures(paths) == 0 and box.state == 'active'


def test_app_admin_heal_never_touches_a_disabled_unit(paths, monkeypatch):
    heal, box = _heal_box(paths, monkeypatch, enabled=False)
    heal.heal(paths, show=box.show)
    assert not any(c[0] in ('reset-failed', 'start') for c in box.calls)
    assert box.state == 'failed' and heal.failures(paths) == 0


# --- the gate API socket (gate_socket_heal) ---

GATE = 'boxmunge-apid-gate.socket'


def test_failed_gate_socket_is_pending_then_asks_for_a_look(paths, monkeypatch):
    from boxmunge import gate_socket_heal
    monkeypatch.setattr('os.geteuid', lambda: 0)
    states = {UNIT: {'ActiveState': 'active'}, GATE: {'ActiveState': 'failed', 'Result': 'start-limit-hit'}}
    check = check_app_admin(paths, show=lambda: states)
    assert check.status == 'warn' and 'boxmunge-apid-gate.socket failed (start-limit-hit)' in check.detail
    assert 'passkey gate cannot start' in check.detail and 'restarts it every 5 minutes' in check.detail
    assert 'sudo' not in check.detail
    monkeypatch.setattr(gate_socket_heal, 'failures', lambda p: 3)
    check = check_app_admin(paths, show=lambda: states)
    assert check.status == 'error' and 'stopped trying' in check.detail and f'journalctl -u {GATE}' in check.detail


def _gate_heal_box(paths, monkeypatch, **kw):
    heal, box = _heal_box(paths, monkeypatch, **kw)
    from boxmunge import gate_socket_heal
    monkeypatch.setattr(gate_socket_heal, '_systemctl', heal._systemctl)
    box.show = lambda: {GATE: {'ActiveState': box.state}}
    return gate_socket_heal, box


def test_gate_socket_heal_resets_and_starts_a_failed_enabled_socket(paths, monkeypatch):
    heal, box = _gate_heal_box(paths, monkeypatch)
    heal.heal(paths, show=box.show)
    assert [c for c in box.calls if c[0] != 'is-enabled'] == [('reset-failed', GATE), ('start', GATE)]
    assert box.state == 'active' and heal.failures(paths) == 0


def test_gate_socket_heal_is_three_tries_per_release_and_never_touches_a_disabled_socket(paths, monkeypatch):
    heal, box = _gate_heal_box(paths, monkeypatch, start_works=False)
    for expected in (1, 2, 3):
        heal.heal(paths, show=box.show)
        assert heal.failures(paths) == expected
    box.calls.clear()
    heal.heal(paths, show=box.show)
    assert not any(c[0] == 'start' for c in box.calls)
    monkeypatch.setattr('boxmunge.heal_tries.get_release_semver', lambda: '0.13.8')
    box.start_works = True
    heal.heal(paths, show=box.show)
    assert heal.failures(paths) == 0 and box.state == 'active'
    off, off_box = _gate_heal_box(paths, monkeypatch, enabled=False)
    off.heal(paths, show=off_box.show)
    assert not any(c[0] in ('reset-failed', 'start') for c in off_box.calls)
