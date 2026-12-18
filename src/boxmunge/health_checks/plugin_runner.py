# SPDX-License-Identifier: Apache-2.0
"""Report stalled plugin requests and interrupted image changes."""
import os
import stat
import subprocess
from datetime import datetime, timezone

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_walk import open_dir_path
from boxmunge.health_checks.jobs_runner import parse_show, ShowFailed

PATH_UNIT = 'boxmunge-plugin-runner.path'
SERVICE = 'boxmunge-plugin-runner.service'
FIX = (f'sudo systemctl reset-failed {PATH_UNIT} {SERVICE} && '
       f'sudo systemctl start {PATH_UNIT} && sudo systemctl start {SERVICE}')


def unit_states():
    try:
        done = subprocess.run(['systemctl', 'show', PATH_UNIT, SERVICE, '-p', 'Id', '-p', 'ActiveState', '-p', 'Result'],
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShowFailed(str(exc)) from exc
    if done.returncode:
        raise ShowFailed(done.stderr.strip()[:300])
    return parse_show(done.stdout)


def _entries(path):
    try:
        fd = open_dir_path(path)
    except FileNotFoundError:
        return []
    try:
        with os.scandir(fd) as entries:
            return [(entry.name, entry.stat(follow_symlinks=False)) for entry in entries]
    finally:
        os.close(fd)


def check_plugin_runner(paths, *, show=unit_states, now=None):
    now = (now or datetime.now(timezone.utc)).timestamp()
    try:
        states = show()
        state = states.get(PATH_UNIT, {}).get('ActiveState')
        try:
            queued = _entries(paths.plugin_requests / 'queue')
            claimed = _entries(paths.plugin_requests / 'processing')
            records = _entries(paths.upgrade_root)
        except PermissionError:
            if os.geteuid() == 0:
                raise
            if state == 'failed' or states.get(SERVICE, {}).get('ActiveState') == 'failed':
                return HealthCheck('plugin-runner', 'error',
                                   f'Plugin runner unit failed. Remedy: {FIX}; journalctl -u {SERVICE}')
            return HealthCheck('plugin-runner', 'skip',
                               f'{PATH_UNIT} is {state or "unknown"}; queue and interrupted changes require root. '
                               'Run sudo boxmunge-server health to inspect them.')
        if state != 'active' and (queued or claimed or state == 'failed'):
            return HealthCheck('plugin-runner', 'error', f'{PATH_UNIT} is {state or "unknown"}; queued requests cannot run. Remedy: {FIX}; journalctl -u {SERVICE}')
        stale = [f'stale claim {name}' for name, info in claimed if now - info.st_mtime > 1800]
        stale += [f'stale {name}' for name, info in records
                  if name in ('plugin-swap.json', 'plugin-prune.json', 'plugin-ready.json')
                  and stat.S_ISREG(info.st_mode) and now - info.st_mtime > 1800]
        if stale:
            return HealthCheck('plugin-runner', 'warn', '; '.join(stale) + f'. Remedy: {FIX}; journalctl -u {SERVICE}')
        return HealthCheck('plugin-runner', 'ok', f'{len(queued)} queued, {len(claimed)} claimed')
    except (OSError, ValueError, ShowFailed) as exc:
        return HealthCheck('plugin-runner', 'warn', f'Cannot inspect plugin runner: {exc}. Remedy: {FIX}')
