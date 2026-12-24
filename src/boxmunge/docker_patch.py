# SPDX-License-Identifier: Apache-2.0
"""Patch the Docker packages in the maintenance window (`docker-patch`).

boxmunge-docker-patch.timer runs this every 15 minutes. It acts once a night,
inside host_patching.window, when host_patching.docker is `window` (the
default), and only when no other boxmunge job runs (the job runner
included), no upgrade holds upgrade.lock or is in probation, and no project
operation holds a project lock. A run:

1. leaves alone packages the operator holds with `apt-mark hold` (noted
   weekly, never alerted as a failure), refreshes apt's lists and plans the
   versions (docker_packages: each package within its installed major; a
   newer major is alerted once, never installed); with something new to
   patch (never when finishing a cut-short run), defers while an upgrade
   left a project pending regeneration on an overlay below this release's
   generation (regen_pending.blocking), alerting once a night with each
   project's redeploy; `--now` goes ahead, saying so;
2. refuses if a project meant to stay down (paused, quarantined, stopped by
   the health monitor) has a stopped container with a restart policy, which
   the daemon restart could start;
3. holds every project's lock, records the run as in progress (in root-only
   upgrade-root/: docker_patch_record), installs the packages (their postinst
   restarts containerd and dockerd; every container stops with it), waits for
   the daemon, and restarts the projects through the same checked start an
   upgrade uses: paused, quarantined and monitor-stopped projects stay down;
4. verifies (docker_patch_outcome): the Engine is at least the minimum,
   user-namespace remapping is as it was, every container with a restart
   policy that was running is running again, and no held project came back.

A failure is alerted. One of the daemon itself (it does not answer, the
Engine is below the minimum, remapping changed, apt failed after changing a
package) is rolled back to the versions recorded before, when the repository
still offers them and no major version was crossed, and verified again. An
apt failure that changed nothing is reported, not rolled back. A container
or start that fails is reported with the rollback command; a project its own
start check refuses is named, and no rollback is suggested for it. A run cut
short (a reboot) keeps its mark and its starting versions through deferrals
and refusals, and the next tick in the window finishes or rolls it back.
"""
from __future__ import annotations

import fcntl
import os
import subprocess
import sys
from contextlib import ExitStack
from datetime import datetime, timedelta

from boxmunge import docker_packages as pkgs
from boxmunge import docker_patch_record as rec
from boxmunge import docker_patch_steps as steps
from boxmunge.commands.upgrade_steps import _project_dirs
from boxmunge.docker_patch_outcome import (
    COMPONENT, bring_back_and_verify, failed, held, major_notice, roll_back,
    rollback_command,
)
from boxmunge.fileutil import LockError, project_lock
from boxmunge.host_config_alert import load_for_job
from boxmunge.host_patching import Window, docker_patching, reboot_problem
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge import regen_pending
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.upgrade_state import UpgradeInProgress, UpgradeStateError, upgrade_lock
from boxmunge.userns.marker import migration_in_progress

# Jobs that use the daemon for long, change packages, or start operations:
# the run waits for them.
BUSY_UNITS = ("boxmunge-backup.service", "boxmunge-backup-sync.service",
              "boxmunge-maintenance.service", "boxmunge-auto-update.service",
              "boxmunge-autofix.service", "boxmunge-cve-scan.service",
              "boxmunge-container-update.service", "boxmunge-kev-watch.service",
              "boxmunge-jobs.service", "boxmunge-plugin-runner.service",
              "boxmunge-rehearsal.service", "boxmunge-self-test.service",
              "apt-daily-upgrade.service")
# Results that end a night: the next tick waits for the next window.
_FINISHED = ("patched", "nothing", "failed", "rolled_back", "held")
HOLD_NOTE_INTERVAL = timedelta(days=7)
read_record = rec.read_record


class Deferred(Exception):
    """Not now: another job or operation is running; the next tick retries."""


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
    record = rec.read_record(paths)
    if record.get("night") == night and record.get("result") in _FINISHED:
        return 0
    problem = reboot_problem(setting.window)
    if problem is not None:
        return failed(paths, night, f"not patched: {problem}", carry=True)
    return _locked_run(paths, night)


def run_now(paths: BoxPaths) -> int:
    """The operator's run, whatever the setting and the time."""
    return _locked_run(paths, datetime.now().date().isoformat(), forced=True)


def _locked_run(paths: BoxPaths, night: str, *, forced: bool = False) -> int:
    fd = open_root_lock(paths, paths.docker_patch_lock)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("docker-patch: another run holds the lock; nothing done")
            return 0
        try:
            with upgrade_lock(paths):
                return _run(paths, night, forced=forced)
        except UpgradeInProgress:
            return _deferred(paths, night, "an upgrade holds upgrade.lock")
        except Deferred as e:
            return _deferred(paths, night, str(e))
        except UpgradeStateError as e:
            return failed(paths, night, f"not patched: {e}", carry=True)
    finally:
        os.close(fd)


def _deferred(paths: BoxPaths, night: str, why: str) -> int:
    rec.record(paths, night, "deferred", why, carry=True)
    log_operation(COMPONENT, f"Docker patch deferred: {why}", paths)
    print(f"docker-patch: deferred: {why}")
    return 0


def _awaiting_regeneration(paths: BoxPaths, night: str, *, forced: bool) -> int | None:
    """Deferred (0), before Docker is touched, while the daemon restart would
    start projects on overlays below this release's generation, which their
    start checks can refuse (regen_pending.blocking). Alerted once a night;
    every tick retries, so the patch goes ahead in the window once each is
    redeployed. The operator's `--now` goes ahead, saying so (None)."""
    try:
        stale = regen_pending.blocking(paths)
    except regen_pending.RecordError as e:
        return failed(paths, night, f"not patched: {e}", carry=True)
    if not stale:
        return None
    fixes = "; ".join(f"{n} (not regenerated by the upgrade to {r}): run "
                      f"`{redeploy_or_bare(paths, n)}`" for n, r in sorted(stale.items()))
    why = (f"projects still need their config regenerated, and the daemon restart would start them on "
           f"configs an older release wrote: {fixes}")
    if forced:
        note = (f"patching anyway (docker-patch --now), though {why}. Their start checks "
                f"may refuse them after the restart; the run names any it refuses")
        log_warning(COMPONENT, f"Docker patch: {note}", paths)
        print(f"docker-patch: WARNING: {note}", file=sys.stderr, flush=True)
        return None
    _deferred(paths, night, why)
    if rec.read_record(paths).get("regen_alerted") != night:
        notify(paths, "Docker patch waiting for projects to be redeployed",
               f"{why}. The patch runs in the window once they are.", component=COMPONENT,
               priority=1)
        rec.note(paths, regen_alerted=night)
    return 0


def _busy() -> list[str]:
    result = subprocess.run(["systemctl", "is-active", *BUSY_UNITS], capture_output=True,
                            text=True, check=False, timeout=30)
    states = result.stdout.split()
    if len(states) != len(BUSY_UNITS):
        raise Deferred(f"systemctl did not report the state of the other jobs: "
                       f"{result.stderr.strip()}")
    return [unit for unit, state in zip(BUSY_UNITS, states)
            if state in ("active", "activating", "deactivating", "reloading")]


def _operator_hold(paths: BoxPaths, night: str, names: list[str]) -> int:
    """Packages held with apt-mark are the operator's: skipped quietly, and
    noted at most once a week."""
    detail = (f"{', '.join(names)} held with apt-mark hold: boxmunge leaves the Docker "
              f"packages to you while any is held (apt-mark unhold to have them patched)")
    rec.record(paths, night, "held", detail, carry=True)
    noted = rec.read_record(paths).get("hold_noted_at")
    now = datetime.now().astimezone()
    if noted is None or now - datetime.fromisoformat(noted) >= HOLD_NOTE_INTERVAL:
        notify(paths, "Docker packages held", detail, component=COMPONENT)
        rec.note(paths, hold_noted_at=now.isoformat(timespec="seconds"))
    return 0


def _run(paths: BoxPaths, night: str, *, forced: bool = False) -> int:
    busy = _busy()
    if busy:
        raise Deferred(f"waiting for {', '.join(busy)}")
    if not forced and os.path.lexists(paths.probation):
        # The daemon restart would fail the probation's health checks and
        # roll a healthy release back; a later tick in the window runs it.
        raise Deferred("waiting: an upgrade is in probation")
    if migration_in_progress(paths) is not None:
        raise Deferred("a user-namespace migration is open")
    previous = rec.read_record(paths)
    interrupted = bool(previous.get("in_progress"))
    try:
        holds = pkgs.held()
        if holds:
            return _operator_hold(paths, night, holds)
        steps.refresh_lists()
        packages = pkgs.query()
        plan = pkgs.plan(packages)
    except (steps.PatchStepError, pkgs.PackageQueryError) as e:
        return failed(paths, night, f"could not plan the Docker patch: {e}", carry=True)
    major_notice(paths, plan)
    if not plan.changes and not interrupted:
        rec.record(paths, night, "nothing", "the Docker packages are up to date")
        return 0
    if plan.changes and not interrupted:  # recovering a cut-short run never waits
        waiting = _awaiting_regeneration(paths, night, forced=forced)
        if waiting is not None:
            return waiting
    # What a cut-short run installed is undone, if need be, to what it found:
    # its record's starting versions, then this run's.
    undo = {**plan.changes, **{n: (str(v[0]), str(v[1]))
                               for n, v in (previous.get("changes") or {}).items()}} \
        if interrupted else dict(plan.changes)
    with ExitStack() as locks:
        names = [d.name for d in _project_dirs(paths)]
        for name in names:
            try:
                locks.enter_context(project_lock(name, paths))
            except LockError as e:
                raise Deferred(f"project {name} is busy ({e})") from e
        return _apply(paths, night, names, plan.changes, undo, packages, interrupted)


def _apply(paths: BoxPaths, night: str, names: list[str], changes: dict[str, tuple[str, str]],
           undo: dict[str, tuple[str, str]], packages: dict[str, pkgs.Package],
           interrupted: bool) -> int:
    """Install `changes`; on a failure, roll back to the starting versions in
    `undo` (which also holds what an interrupted run had installed)."""
    try:
        would_start = [c for n in names if held(paths, n) for c in steps.stopped_restartable(n)]
        if would_start:
            return failed(paths, night, f"not patched: the daemon restart could start "
                          f"{', '.join(would_start)}, of projects meant to stay down (a "
                          f"restart policy other than no); pause or quarantine sets it to no",
                          carry=True)
        before = steps.restarting_containers()
        remapped = steps.userns_remapped()
    except steps.PatchStepError as e:
        return failed(paths, night, f"not patched: {e}", carry=True)
    rec.record(paths, night, "running", "installing", changes=undo, in_progress=True)
    try:
        if changes:
            steps.install({n: target for n, (_, target) in changes.items()})
        steps.wait_for_daemon()
        verdict = bring_back_and_verify(paths, names, before, remapped)
    except steps.PatchStepError as e:
        if not _changed(undo):
            # Nothing changed: an interrupted run this one resumed still stands.
            return failed(paths, night, f"{e}. No package changed, so nothing was rolled "
                          f"back", carry=interrupted)
        return roll_back(paths, night, names, undo, packages, before, remapped, [str(e)])
    done = ", ".join(f"{n} {a} -> {b}" for n, (a, b) in sorted(undo.items()))
    if verdict.daemon:
        return roll_back(paths, night, names, undo, packages, before, remapped,
                         verdict.daemon)
    if verdict.broken or verdict.refused:
        undo_hint = (f" To undo the patch: {rollback_command(undo)}"
                     if verdict.broken and undo else "")
        return failed(paths, night, f"patched ({done or 'nothing new'}), but "
                      f"{'; '.join(verdict.broken + verdict.refused)}.{undo_hint}", undo)
    rec.record(paths, night, "patched", done or "finished an interrupted run", changes=undo)
    log_operation(COMPONENT, f"Docker packages patched: {done or 'nothing new'}", paths)
    return 0


def _changed(undo: dict[str, tuple[str, str]]) -> bool:
    """Whether any package is no longer at the version the run started from
    (True when apt cannot say: the rollback path checks for itself)."""
    try:
        now = pkgs.installed(pkgs.query())
    except pkgs.PackageQueryError:
        return True
    return any(now.get(n) != old for n, (old, _) in undo.items())
