# SPDX-License-Identifier: Apache-2.0
"""Report a failed boot-time restore of the private admin socket directories."""
import subprocess

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks.jobs_runner import ShowFailed, parse_show

UNIT = 'boxmunge-app-admin.service'
FIX = f'sudo systemctl reset-failed {UNIT} && sudo boxmunge-server ui app-keys heal'


def unit_state():
    try:
        done = subprocess.run(['systemctl', 'show', UNIT, '-p', 'Id', '-p', 'ActiveState', '-p', 'Result'],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShowFailed(str(exc)) from exc
    if done.returncode:
        raise ShowFailed(done.stderr.strip()[:300])
    return parse_show(done.stdout).get(UNIT, {})


def check_app_admin(paths, *, show=unit_state):
    try:
        state = show()
    except ShowFailed as exc:
        return HealthCheck('app-admin', 'warn', f'Cannot inspect {UNIT}: {exc}. Remedy: {FIX}')
    if state.get('ActiveState') == 'failed':
        return HealthCheck('app-admin', 'error',
                           f'{UNIT} failed ({state.get("Result", "unknown")}); admin socket directories may not be '
                           f'restored after a reboot. Remedy: {FIX}; journalctl -u {UNIT}')
    return HealthCheck('app-admin', 'ok', f'{UNIT} is {state.get("ActiveState", "not installed")}')
