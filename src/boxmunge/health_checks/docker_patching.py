# SPDX-License-Identifier: Apache-2.0
"""Health check: are Docker Engine, containerd and runc being patched?

Reports host_patching.docker and what apt has pending for the Docker
packages (docker_packages), with the record of the window's runs
(docker_patch_record, root-only: run as deploy, the check is skipped). Warns,
never errors, as auto-updates does: a held or failed patch needs the
operator, not a platform rollback during probation.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config
from boxmunge.docker_packages import PackageQueryError, Plan, plan, query
from boxmunge.docker_patch_record import RecordError, read_record
from boxmunge.host_patching import RISK, docker_patching, reboot_problem
from boxmunge.paths import BoxPaths

NAME = "docker-patching"
# Nights a pending patch may go without a successful run (busy jobs, a
# project lock) before it is worth a warning.
STALE_NIGHTS = 3


def _pending(found: Plan) -> str:
    return ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(found.changes.items()))


def _older_than_an_hour(at: object) -> bool:
    try:
        started = datetime.fromisoformat(str(at))
    except ValueError:
        return True
    return datetime.now(started.tzinfo) - started > timedelta(hours=1)


def summary(paths: BoxPaths) -> tuple[str, str]:
    """(status, detail) of Docker patching on this box; `doctor` shows it too."""
    try:
        setting = docker_patching(load_config(paths, reads=("host_patching",)))
        found = plan(query())
        record = read_record(paths)
    except (ConfigError, PackageQueryError, RecordError) as e:
        return "warn", f"cannot tell whether Docker is patched: {e}"
    except PermissionError as e:
        return "skip", f"needs root ({e})"
    pending = _pending(found)
    majors = (f"; a new major is available, which upgrading to is yours to do: "
              f"{', '.join(f'{n} {v}' for n, v in sorted(found.new_majors.items()))}"
              if found.new_majors else "")
    if setting.manual:
        if pending:
            return "warn", f"{RISK} Pending: {pending}. Install them: sudo boxmunge-server " \
                           f"docker-patch --now{majors}"
        return "ok", f"manual (host_patching.docker); nothing pending{majors}"
    problem = reboot_problem(setting.window)
    if problem is not None:
        return "warn", problem
    last = f"last run {record.get('night')}: {record.get('result')}" if record else "no run yet"
    if record.get("in_progress") and _older_than_an_hour(record.get("started")):
        return "warn", (f"a Docker patch run started {record.get('started')} did not finish; "
                        f"the next tick in the window ({setting.window}) finishes or rolls it "
                        f"back, or run sudo boxmunge-server docker-patch --now{majors}")
    if record.get("result") in ("failed", "rolled_back"):
        return "warn", f"the last Docker patch did not complete: {record.get('detail')}{majors}"
    if record.get("result") == "held":
        return "ok", f"{record.get('detail')}{majors}"
    base = record.get("last_success") or record.get("since")
    if pending and base is not None and \
            date.fromisoformat(base) < date.today() - timedelta(days=STALE_NIGHTS):
        why = record.get("detail") if record.get("result") == "deferred" else last
        return "warn", (f"pending, with no successful Docker patch since {base} "
                        f"({setting.window} each night): {pending}. Kept back by: {why}{majors}")
    return "ok", f"patched nightly in {setting.window}; {last}; pending: {pending or 'none'}{majors}"


def check_docker_patching(paths: BoxPaths) -> HealthCheck:
    status, detail = summary(paths)
    return HealthCheck(NAME, status, detail)
