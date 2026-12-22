# SPDX-License-Identifier: Apache-2.0
"""Report failed app admin directory restoration, worker socket activation,
a failed gate API socket, and a worker that is not running (it records the usage history from boot)."""
import os
import subprocess

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks.jobs_runner import ShowFailed, parse_show

UNIT = 'boxmunge-app-admin.service'
SOCKET = 'boxmunge-apid-worker.socket'
WORKER = 'boxmunge-apid-worker.service'
GATE_SOCKET = 'boxmunge-apid-gate.socket'


class KeysUnreadable(Exception):
    """config/app-keys is 0700 root; only root can say whether it holds keys."""


def has_app_keys(paths):
    if os.geteuid() != 0:
        raise KeysUnreadable
    keys = paths.config / 'app-keys'
    try:
        return keys.is_dir() and any(keys.iterdir())
    except PermissionError as exc:
        raise KeysUnreadable from exc


def unit_state():
    try:
        done = subprocess.run(['systemctl', 'show', UNIT, SOCKET, WORKER, GATE_SOCKET, '-p', 'Id', '-p', 'ActiveState', '-p', 'Result'],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShowFailed(str(exc)) from exc
    if done.returncode:
        raise ShowFailed(done.stderr.strip()[:300])
    return parse_show(done.stdout)


def healing(paths):
    """How many automatic restarts of the worker have failed, and whether
    root's health tick has given up. Only root can read the record; any other
    caller sees the restarts as still pending (root's record supplies the
    row for them)."""
    from boxmunge.worker_heal import MAX_TRIES, failures
    if os.geteuid() != 0:
        return 0, False
    count = failures(paths)
    return count, count >= MAX_TRIES


def _healing_note(paths, what, unit, heal=None):
    """`heal`: the module whose record counts the tries (worker_heal by default)."""
    from boxmunge.heal_tries import MAX_TRIES
    if os.geteuid() != 0:   # root's record supplies the dashboard's row; this one has no counts
        return f"{what} Root's health check reports whether it is restarting it.", False
    if heal is None:
        count, gave_up = healing(paths)
    else:
        count = heal.failures(paths)
        gave_up = count >= MAX_TRIES
    if gave_up:
        return (f'{what} Root\'s health check restarted it {count} times without success and stopped trying. '
                f'Look at journalctl -u {unit} to see why it fails.'), True
    return (f'{what} Root\'s health check restarts it every 5 minutes '
            f'({count} of {MAX_TRIES} tries failed so far).'), False


def check_app_admin(paths, *, show=unit_state):
    try:
        states = show()
    except ShowFailed as exc:
        return HealthCheck('app-admin', 'warn', f'Cannot inspect {UNIT} and {SOCKET}: {exc}. '
                           f"Root's health timer tries again within 5 minutes; systemctl status {UNIT} {SOCKET} shows the units.")
    state = states.get(UNIT, {})
    socket = states.get(SOCKET, {})
    failures = []
    if state.get('ActiveState') == 'failed':
        from boxmunge import app_admin_heal
        note, gave_up = _healing_note(
            paths, f'{UNIT} failed ({state.get("Result", "unknown")}); admin socket directories may not be '
            f'restored after a reboot.', UNIT, app_admin_heal)
        failures.append(note)
        pending = not gave_up
    else:
        pending = False
    if socket.get('ActiveState') == 'failed':
        note, gave_up = _healing_note(
            paths, f'{SOCKET} failed ({socket.get("Result", "unknown")}); app job workers cannot use the signing socket.', SOCKET)
        failures.append(note)
        pending = not gave_up
    gate_socket = states.get(GATE_SOCKET, {})
    if gate_socket.get('ActiveState') == 'failed':
        from boxmunge import gate_socket_heal
        note, gave_up = _healing_note(
            paths, f'{GATE_SOCKET} failed ({gate_socket.get("Result", "unknown")}); the passkey gate cannot start '
            f'until it is running.', GATE_SOCKET, gate_socket_heal)
        failures.append(note)
        pending = not gave_up
    if failures:
        return HealthCheck('app-admin', 'warn' if pending and len(failures) == 1 else 'error',
                           '; '.join(failures))
    worker = states.get(WORKER, {})
    if socket.get('ActiveState') == 'active' and worker.get('ActiveState') in ('inactive', 'failed'):
        why = f'failed ({worker.get("Result", "unknown")})' if worker['ActiveState'] == 'failed' else 'not running'
        note, _ = _healing_note(paths, f'{WORKER} is {why}, so the usage history is not being recorded '
                                f'until a request starts it.', WORKER)
        return HealthCheck('app-admin', 'warn', note)
    if socket.get('ActiveState') == 'inactive':
        try:
            keyed = has_app_keys(paths)
        except KeysUnreadable:
            return HealthCheck('app-admin', 'skip', "inactive; app keys can only be inspected as root; root's health timer checks it")
        if keyed:
            note, gave_up = _healing_note(
                paths, f'{SOCKET} is inactive but app keys are provisioned; app job workers cannot use the signing socket.',
                SOCKET)
            return HealthCheck('app-admin', 'error' if gave_up else 'warn', note)
    return HealthCheck('app-admin', 'ok', f'{UNIT} is {state.get("ActiveState", "not installed")}; '
                       f'{SOCKET} is {socket.get("ActiveState", "not installed")}')
