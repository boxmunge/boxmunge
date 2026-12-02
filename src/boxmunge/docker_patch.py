# SPDX-License-Identifier: Apache-2.0
"""Patch the Docker packages in the maintenance window (`docker-patch`).

boxmunge-docker-patch.timer runs this every 15 minutes. It acts once a night,
inside host_patching.window, when host_patching.docker is `window` (the
default), and only when no other boxmunge job is running and no project
operation holds a project lock. A run:

1. refreshes apt's lists and plans the versions (docker_packages: within the
   installed Engine major; a newer major is alerted once, not installed);
2. refuses if a project meant to stay down (paused, quarantined, stopped by
   the health monitor) has a stopped container with restart policy `always`,
   which the daemon restart would start;
3. holds every project's lock, records the run as in progress, installs the
   packages (their postinst restarts containerd and dockerd; every container
   stops with it), waits for the daemon, and restarts the projects through
   the same checked start an upgrade uses: paused, quarantined and
   monitor-stopped projects stay down;
4. verifies: the Engine is at least the minimum, user-namespace remapping is
   as it was, every container with a restart policy that was running is
   running again, and no held project came back.

A failure is alerted. One of the daemon itself (it does not answer, the
Engine is below the minimum, remapping changed, apt failed) is rolled back
to the versions recorded before, when the repository still offers them, and
verified again; one of the projects is reported with the rollback command,
since rolling the daemon back would restart every container again without
fixing a project. A run cut short (a reboot) is found by the next one, which
brings the projects back and verifies before anything else.
"""
from __future__ import annotations

import fcntl
import os
import subprocess
from contextlib import ExitStack
from datetime import datetime, timedelta
from typing import Any

from boxmunge import docker_packages as pkgs
from boxmunge import docker_patch_steps as steps
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.commands.upgrade_steps import Restart, _project_dirs, _restart_locked
from boxmunge.engine_version import engine_version_problem
from boxmunge.fileutil import LockError, project_lock
from boxmunge.host_config_alert import load_for_job
from boxmunge.host_patching import Window, docker_patching
from boxmunge.lifecycle import is_blocked
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_error, log_operation
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.state import read_state, write_state
from boxmunge.userns.marker import migration_in_progress

COMPONENT = "docker-patch"
# Jobs that use the daemon for long, or change packages: the run waits for them.
BUSY_UNITS = ("boxmunge-backup.service", "boxmunge-backup-sync.service",
              "boxmunge-maintenance.service", "boxmunge-auto-update.service",
              "boxmunge-autofix.service", "boxmunge-cve-scan.service",
              "boxmunge-container-update.service", "boxmunge-kev-watch.service",
              "apt-daily-upgrade.service")
_FINISHED = ("patched", "nothing", "failed", "rolled_back")


class Deferred(Exception):
    """Not now: another job or operation is running; the next tick retries."""


def read_record(paths: BoxPaths) -> dict[str, Any]:
    return read_state(paths.docker_patch_state)


def _record(paths: BoxPaths, night: str, result: str, detail: str, *,
            changes: dict[str, tuple[str, str]] | None = None,
            in_progress: bool = False) -> None:
    previous = read_record(paths)
    write_state(paths.docker_patch_state, {
        "night": night, "result": result, "detail": detail, "in_progress": in_progress,
        "at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "changes": {k: list(v) for k, v in (changes or {}).items()},
        "major_alerted": previous.get("major_alerted")})


def night_of(now: datetime, window: Window) -> str:
    """The date the window holding `now` opened on."""
    opened = now - timedelta(days=1) if window.start > window.end and \
        now.time() < window.end else now
    return opened.date().isoformat()


def run_scheduled(paths: BoxPaths, now: datetime | None = None) -> int:
    """The timer's run. Raises ConfigError when host_patching is wrong."""
    now = now or datetime.now()
    setting = docker_patching(load_for_job(paths, COMPONENT, reads=("host_patching",)))
    if setting.manual or not setting.window.holds(now):
        return 0
    night = night_of(now, setting.window)
    record = read_record(paths)
    if record.get("night") == night and record.get("result") in _FINISHED \
            and not record.get("in_progress"):
        return 0
    return _locked_run(paths, night)


def run_now(paths: BoxPaths) -> int:
    """The operator's run, whatever the setting and the time."""
    return _locked_run(paths, datetime.now().date().isoformat())


def _locked_run(paths: BoxPaths, night: str) -> int:
    fd = open_root_lock(paths, paths.docker_patch_lock)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("docker-patch: another run holds the lock; nothing done")
            return 0
        try:
            return _run(paths, night)
        except Deferred as e:
            _record(paths, night, "deferred", str(e))
            log_operation(COMPONENT, f"Docker patch deferred: {e}", paths)
            print(f"docker-patch: deferred: {e}")
            return 0
    finally:
        os.close(fd)


def _busy() -> list[str]:
    result = subprocess.run(["systemctl", "is-active", *BUSY_UNITS], capture_output=True,
                            text=True, check=False, timeout=30)
    states = result.stdout.split()
    if len(states) != len(BUSY_UNITS):
        raise Deferred(f"systemctl did not report the state of the other jobs: "
                       f"{result.stderr.strip()}")
    return [unit for unit, state in zip(BUSY_UNITS, states)
            if state in ("active", "activating", "deactivating", "reloading")]


def _run(paths: BoxPaths, night: str) -> int:
    busy = _busy()
    if busy:
        raise Deferred(f"waiting for {', '.join(busy)}")
    if migration_in_progress(paths) is not None:
        raise Deferred("a user-namespace migration is open")
    previous = read_record(paths)
    interrupted = bool(previous.get("in_progress"))
    try:
        steps.refresh_lists()
        packages = pkgs.query()
        plan = pkgs.plan(packages)
    except (steps.PatchStepError, pkgs.PackageQueryError) as e:
        return _failed(paths, night, f"could not plan the Docker patch: {e}", {})
    _major_notice(paths, plan.new_major)
    if not plan.changes and not interrupted:
        _record(paths, night, "nothing", "the Docker packages are up to date")
        return 0
    with ExitStack() as held:
        names = [d.name for d in _project_dirs(paths)]
        for name in names:
            try:
                held.enter_context(project_lock(name, paths))
            except LockError as e:
                raise Deferred(f"project {name} is busy ({e})") from e
        # What a cut-short run installed is undone, if need be, to what it
        # found: its record's starting versions, then this run's.
        undo = {**plan.changes, **{n: (str(v[0]), str(v[1])) for n, v in
                                   (previous.get("changes") or {}).items()}} \
            if interrupted else dict(plan.changes)
        return _apply(paths, night, names, plan.changes, undo, packages)


def _apply(paths: BoxPaths, night: str, names: list[str], changes: dict[str, tuple[str, str]],
           undo: dict[str, tuple[str, str]], packages: dict[str, pkgs.Package]) -> int:
    """Install `changes`; on a failure, roll back to the starting versions in
    `undo` (which also holds what an interrupted run had installed)."""
    try:
        would_start = [c for n in names if _held(paths, n) for c in steps.stopped_always(n)]
        if would_start:
            return _failed(paths, night, f"not patched: the daemon restart would start "
                           f"{', '.join(would_start)}, of projects meant to stay down "
                           f"(restart policy always); pause or quarantine sets it to no", {})
        before = steps.restarting_containers()
        remapped = steps.userns_remapped()
    except steps.PatchStepError as e:
        return _failed(paths, night, f"not patched: {e}", {})
    _record(paths, night, "running", "installing", changes=undo, in_progress=True)
    try:
        if changes:
            steps.install({n: target for n, (_, target) in changes.items()})
        steps.wait_for_daemon()
        daemon, projects = _bring_back_and_verify(paths, names, before, remapped)
    except steps.PatchStepError as e:
        daemon, projects = [str(e)], []
    done = ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(undo.items()))
    if daemon:
        return _roll_back(paths, night, names, undo, packages, before, remapped, daemon)
    if projects:
        return _failed(paths, night, f"patched ({done}), but {'; '.join(projects)}. To "
                       f"undo the patch: {_rollback_command(undo)}", undo)
    _record(paths, night, "patched", done, changes=undo)
    log_operation(COMPONENT, f"Docker packages patched: {done or 'nothing new'}", paths)
    return 0


def _held(paths: BoxPaths, name: str) -> bool:
    return is_blocked(name, paths) is not None or is_monitor_stopped(name, paths)


def _bring_back_and_verify(paths: BoxPaths, names: list[str], before: set[str],
                           remapped: bool) -> tuple[list[str], list[str]]:
    """(problems of the daemon, problems of the projects). Caller holds
    every project's lock."""
    daemon = [p for p in (engine_version_problem(),) if p is not None]
    if steps.userns_remapped() != remapped:
        daemon.append("user-namespace remapping is " + ("off" if remapped else "on") +
                      " after the patch, and was not before (check /etc/docker/daemon.json)")
    result = Restart()
    for project_dir in _project_dirs(paths):
        if project_dir.name in names:
            _restart_locked(paths, project_dir, project_dir.name, (), result,
                            component=COMPONENT)
    projects = [f"{n} did not start (see the log)" for n in result.failed]
    projects += [f"{n} was refused by its start check" for n in result.start_refused]
    missing = steps.missing_after(before)
    if missing:
        projects.append(f"these containers are not running again: {', '.join(missing)}")
    woken = [n for n in names if _held(paths, n) and steps.running_in(n)]
    if woken:
        projects.append(f"projects meant to stay down are running: {', '.join(woken)}")
    return daemon, projects


def _rollback_command(changes: dict[str, tuple[str, str]]) -> str:
    versions = " ".join(f"{n}={a}" for n, (a, _) in sorted(changes.items()))
    return f"apt-get install --allow-downgrades {versions}"


def _roll_back(paths: BoxPaths, night: str, names: list[str],
               changes: dict[str, tuple[str, str]], packages: dict[str, pkgs.Package],
               before: set[str], remapped: bool, why: list[str]) -> int:
    reason = "; ".join(why)
    if not changes:
        return _failed(paths, night, f"{reason}. Nothing to roll back: no package was "
                       f"changed", changes)
    gone = sorted(n for n, (old, _) in changes.items()
                  if n not in packages or not packages[n].downloadable(old))
    if gone:
        return _failed(paths, night, f"{reason}. Not rolled back: the repository no "
                       f"longer offers the previous {', '.join(gone)}", changes)
    try:
        steps.install({n: old for n, (old, _) in changes.items()}, downgrade=True)
        steps.wait_for_daemon()
        daemon, projects = _bring_back_and_verify(paths, names, before, remapped)
    except steps.PatchStepError as e:
        daemon, projects = [str(e)], []
    if daemon or projects:
        return _failed(paths, night, f"{reason}. The rollback to the previous versions "
                       f"failed too: {'; '.join(daemon + projects)}", changes)
    detail = f"{reason}. Rolled back to {', '.join(f'{n} {a}' for n, (a, _) in sorted(changes.items()))}"
    _record(paths, night, "rolled_back", detail, changes=changes)
    log_error(COMPONENT, f"Docker patch rolled back: {detail}", paths)
    notify(paths, "Docker patch rolled back", detail, component=COMPONENT, priority=1)
    return 1


def _failed(paths: BoxPaths, night: str, detail: str,
            changes: dict[str, tuple[str, str]]) -> int:
    _record(paths, night, "failed", detail, changes=changes)
    log_error(COMPONENT, f"Docker patch failed: {detail}", paths)
    notify(paths, "Docker patch failed", detail, component=COMPONENT, priority=1)
    print(f"docker-patch: FAILED: {detail}")
    return 1


def _major_notice(paths: BoxPaths, version: str | None) -> None:
    """Alert once per version that a newer Engine major is available."""
    record = read_record(paths)
    if version is None or record.get("major_alerted") == version:
        return
    notify(paths, "A new Docker Engine major version is available",
           f"Docker Engine {version} is available. boxmunge patches Docker within the "
           f"installed major version; a new major is a feature upgrade left to you. Read "
           f"Docker's release notes, then as root at a quiet time: "
           f"{pkgs.MAJOR_UPGRADE_COMMAND}", component=COMPONENT)
    write_state(paths.docker_patch_state, {**record, "major_alerted": version})
