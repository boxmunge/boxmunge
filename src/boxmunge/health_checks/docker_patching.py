# SPDX-License-Identifier: Apache-2.0
"""Health check: are Docker Engine, containerd and runc being patched?

Reports host_patching.docker and what apt has pending for the Docker
packages (docker_packages), with the last run of the window's patch
(docker_patch). Warns, never errors, as auto-updates does: a held or failed
patch needs the operator, not a platform rollback during probation.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config
from boxmunge.docker_packages import PackageQueryError, Plan, plan, query
from boxmunge.host_patching import RISK, docker_patching
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

NAME = "docker-patching"
# Nights the window may miss (busy jobs, a project lock) before a pending
# patch is worth a warning.
STALE_NIGHTS = 2


def _pending(found: Plan) -> str:
    return ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(found.changes.items()))


def summary(paths: BoxPaths) -> tuple[str, str]:
    """(status, detail) of Docker patching on this box; `doctor` shows it too."""
    from boxmunge.docker_patch import read_record
    try:
        setting = docker_patching(load_config(paths, reads=("host_patching",)))
        found = plan(query())
        record = read_record(paths)
    except (ConfigError, PackageQueryError, StateError) as e:
        return "warn", f"cannot tell whether Docker is patched: {e}"
    pending = _pending(found)
    major = (f"; Docker Engine {found.new_major} (a new major) is available: upgrading to "
             f"it is yours to do" if found.new_major else "")
    if setting.manual:
        if pending:
            return "warn", f"{RISK} Pending: {pending}. Install them: sudo boxmunge-server " \
                           f"docker-patch --now{major}"
        return "ok", f"manual (host_patching.docker); nothing pending{major}"
    last = f"last run {record.get('night')}: {record.get('result')}" if record else "no run yet"
    if record.get("in_progress") and _older_than_an_hour(record.get("at")):
        return "warn", (f"a Docker patch run started {record.get('at')} did not finish; the "
                        f"next tick in the window ({setting.window}) finishes it, or run "
                        f"sudo boxmunge-server docker-patch --now{major}")
    if record.get("result") in ("failed", "rolled_back"):
        return "warn", f"the last Docker patch did not complete: {record.get('detail')}{major}"
    night = record.get("night")
    if pending and (night is None or
                    date.fromisoformat(night) < date.today() - timedelta(days=STALE_NIGHTS)):
        return "warn", (f"pending since before the last {STALE_NIGHTS} windows "
                        f"({setting.window}): {pending}; {last}: {record.get('detail', '')}{major}")
    return "ok", f"patched nightly in {setting.window}; {last}; pending: {pending or 'none'}{major}"


def _older_than_an_hour(at: object) -> bool:
    try:
        started = datetime.fromisoformat(str(at))
    except ValueError:
        return True
    return datetime.now(started.tzinfo) - started > timedelta(hours=1)


def check_docker_patching(paths: BoxPaths) -> HealthCheck:
    status, detail = summary(paths)
    return HealthCheck(NAME, status, detail)
