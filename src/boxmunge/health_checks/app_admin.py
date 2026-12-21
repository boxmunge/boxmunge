# SPDX-License-Identifier: Apache-2.0
"""Report failed app admin directory restoration, worker socket activation,
and a worker that is not running (it records the usage history from boot)."""
import os
import subprocess

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks.jobs_runner import ShowFailed, parse_show

UNIT = 'boxmunge-app-admin.service'
SOCKET = 'boxmunge-apid-worker.socket'
WORKER = 'boxmunge-apid-worker.service'
FIX = f'sudo systemctl reset-failed {UNIT} && sudo boxmunge-server ui app-keys heal'
SOCKET_FIX = f'sudo systemctl reset-failed {SOCKET} && sudo systemctl start {SOCKET}'
WORKER_FIX = f'sudo systemctl reset-failed {WORKER} && sudo systemctl start {WORKER}'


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
        done = subprocess.run(['systemctl', 'show', UNIT, SOCKET, WORKER, '-p', 'Id', '-p', 'ActiveState', '-p', 'Result'],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShowFailed(str(exc)) from exc
    if done.returncode:
        raise ShowFailed(done.stderr.strip()[:300])
    return parse_show(done.stdout)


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
        failures.append(f'{UNIT} failed ({state.get("Result", "unknown")}); admin socket directories may not be '
                        f'restored after a reboot. Remedy: {FIX}; journalctl -u {UNIT}')
    if socket.get('ActiveState') == 'failed':
        failures.append(f'{SOCKET} failed ({socket.get("Result", "unknown")}); app job workers cannot use '
                        f'the signing socket. Remedy: {SOCKET_FIX}; journalctl -u {SOCKET}')
    if failures:
        return HealthCheck('app-admin', 'error',
                           '; '.join(failures))
    worker = states.get(WORKER, {})
    if socket.get('ActiveState') == 'active' and worker.get('ActiveState') in ('inactive', 'failed'):
        why = f'failed ({worker.get("Result", "unknown")})' if worker['ActiveState'] == 'failed' else 'not running'
        return HealthCheck('app-admin', 'warn', f'{WORKER} is {why}, so the usage history is not being recorded '
                           f'until a request starts it. Remedy: {WORKER_FIX}; journalctl -u {WORKER}')
    if socket.get('ActiveState') == 'inactive':
        try:
            keyed = has_app_keys(paths)
        except KeysUnreadable:
            return HealthCheck('app-admin', 'skip', "inactive; app keys can only be inspected as root; root's health timer checks it")
        if keyed:
            return HealthCheck('app-admin', 'warn', f'{SOCKET} is inactive but app keys are provisioned; app job workers '
                               f'cannot use the signing socket. Remedy: sudo systemctl start {SOCKET}')
    return HealthCheck('app-admin', 'ok', f'{UNIT} is {state.get("ActiveState", "not installed")}; '
                       f'{SOCKET} is {socket.get("ActiveState", "not installed")}')
