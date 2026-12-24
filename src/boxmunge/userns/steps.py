# SPDX-License-Identifier: Apache-2.0
"""The migration's steps around the downtime: the backups before it, the
disk check just before it, and the checks and report once the box runs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from boxmunge.backup import BackupKind
from boxmunge.config import load_config
from boxmunge.userns.orphans import orphan_paths
from boxmunge.notify import notify
from boxmunge.userns.marker import migration_in_progress
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.pause import read_paused_state
from boxmunge.userns.inventory import Inventory
from boxmunge.userns.journal import Journal
from boxmunge.userns.preflight_checks import Report, disk
from boxmunge.userns.switch import MigrationError

COMPONENT = "userns-migrate"
# An upgrade's migration prints its report on lines with this prefix; the
# shim carries them into the upgrade's alert (usernsbridge.sh, userns_step_notes).
UPGRADE_NOTE = "UPGRADE-NOTE: "
CROWDSEC_LOG = Path("/var/log/crowdsec.log")
_CADDY = "boxmunge-caddy"
_CROWDSEC_WAIT = 60


def _backups(paths: BoxPaths, inv: Inventory) -> None:
    from boxmunge.commands.backup_cmd import backup_locked
    from boxmunge.commands.backup_sync_cmd import run_backup_sync
    for p in inv.projects:
        if not paths.project_manifest(p).exists():
            continue
        try:
            # Read, not looked for: a record that cannot be read must not
            # pass for "paused" and skip this backup.
            paused = read_paused_state(p, paths) is not None
        except StateError as e:
            raise MigrationError(f"{e}; nothing was stopped") from e
        if paused:
            print(f"  {p} is paused: no pre-migration backup (its containers are stopped); "
                  f"its data is carried like any other")
            continue
        if backup_locked(p, paths, kind=BackupKind.PREMIGRATE) != 0:
            raise MigrationError(f"the pre-migration backup of {p} failed; nothing was stopped")
    if load_config(paths, strict=True).get("backup_remote") and run_backup_sync(paths) != 0:
        raise MigrationError("backup-sync failed; nothing was stopped")


def done_so_far(paths: BoxPaths, j: Journal | None) -> str:
    """What a migration refused before its downtime has already done, for
    the refusal to say instead of claiming nothing changed: an earlier run
    killed in its downtime left the timers and the projects stopped (its
    marker says so) until the migration is finished or rolled back."""
    if j is None:
        return "Nothing was changed."
    done = []
    workers = j.items.get("workers-removed", "0")
    if workers.isdigit() and int(workers):
        done.append(f"{workers} project build worker(s) and their caches were removed (each "
                    f"project's next build makes a new one)")
    archived = orphan_paths(j)
    if archived:
        done.append(f"{len(archived)} orphan volume(s) were archived under "
                    f"{archived[0].parent} and removed")
    if j.reached("prepared"):
        done.append("the pre-migration backups were made")
    if migration_in_progress(paths) is not None:
        return ("An earlier run stopped the boxmunge timers and the projects, and they stay "
                "stopped until userns-migrate finishes or userns-rollback undoes it"
                + (f"; also {'; '.join(done)}." if done else "."))
    return "Nothing was stopped" + (f", but {'; '.join(done)}." if done else ".")


def disk_before_downtime(paths: BoxPaths, inv: Inventory, images_dir: Path,
                         j: Journal) -> None:
    """Free space again, once the tarballs and backups are written: the
    load and a rollback's own tarballs still need room. Refused here, this
    run has stopped nothing (the refusal says if an earlier one did)."""
    r = Report()
    disk(inv, r, images_dir, done=done_so_far(paths, j))
    if r.refusals:
        raise MigrationError(r.refusals[0])


def crowdsec_tails_caddy() -> str | None:
    """Restart CrowdSec and wait until it tails the recreated Caddy, as
    install.sh's bootstrap/crowdsec-acquis.sh verifies. Its docker source
    lost the old daemon's container. Returns why not, or None (also when
    CrowdSec is not installed)."""
    if shutil.which("cscli") is None:
        return None
    offset = CROWDSEC_LOG.stat().st_size if CROWDSEC_LOG.exists() else 0
    result = subprocess.run(["systemctl", "restart", "crowdsec"], capture_output=True,
                            text=True, check=False, timeout=120)
    if result.returncode != 0:
        return f"systemctl restart crowdsec failed: {result.stderr.strip()}"
    needle = f'start tail for container {_CADDY}"'.encode()
    deadline = time.monotonic() + _CROWDSEC_WAIT
    while time.monotonic() < deadline:
        try:
            with open(CROWDSEC_LOG, "rb") as f:
                f.seek(offset if os.fstat(f.fileno()).st_size >= offset else 0)  # rotated
                if needle in f.read():
                    return None
        except FileNotFoundError:
            pass  # not written yet since the restart
        time.sleep(1)
    return (f"CrowdSec is not reading {_CADDY}'s access log: {CROWDSEC_LOG} shows no "
            f"'start tail for container {_CADDY}' within {_CROWDSEC_WAIT}s of its restart")


def _final(paths: BoxPaths, j: Journal, results: dict[str, str], *,
           notify_result: bool = True) -> None:
    from boxmunge.commands.check_all import run_check_all
    from boxmunge.commands.security_actions import cmd_security_scan
    from boxmunge.commands.self_test_cmd import run_self_test
    from boxmunge.self_test_record import UPGRADE
    checks = {"cve-scan": cmd_security_scan([], paths),
              "check-all": run_check_all(paths, read_only=False),
              "self-test": run_self_test(paths, trigger=UPGRADE)}
    exits = [f"{name}: exit {rc}" for name, rc in checks.items()]
    lines = [f"{p}: {status}" for p, status in sorted(results.items())] + exits
    lines += [f"Archived orphan volume: {p}" for p in orphan_paths(j)]
    crowdsec = crowdsec_tails_caddy()
    if crowdsec:
        crowdsec = (f"{crowdsec}. Nothing bans attackers on the sites until it does: "
                    f"systemctl restart crowdsec, then read {CROWDSEC_LOG}")
        print(f"ERROR: {crowdsec}", file=sys.stderr)
        lines.append(f"ERROR: {crowdsec}")
    if not notify_result:
        # The upgrade shim alerts after its post-migration health check, with
        # these lines (it reads the orphan archives from the journal itself).
        print(f"{UPGRADE_NOTE}migration final checks: {', '.join(exits)}")
        if crowdsec:
            print(f"{UPGRADE_NOTE}ERROR: {crowdsec}")
        return
    notify(paths, "userns migration applied",
           "\n".join(lines) + "\nSoak for 48 hours, then: sudo /opt/boxmunge/bin/boxmunge-upgrade "
           "userns-commit. To undo: sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback",
           component=COMPONENT, priority=1)


def left_alone(j: Journal) -> list[str]:
    """A warning per tree whose inverse shift left entries alone: ids in
    neither range have no owner to go back to, so they keep theirs, and a
    service may not be able to use them on the old daemon. The rollback
    still completes (the box must come back up, and no rerun could do
    better); the operator chowns those entries by hand."""
    return [f"WARNING: {k.removeprefix('left:').removeprefix('rb:')}: {v}. Give them the owner the "
            f"service expects (chown, as root)" for k, v in sorted(j.items.items())
            if k.startswith("left:")]


def report_back(paths: BoxPaths, j: Journal, prefix: str, title: str, component: str) -> None:
    """The alert once a rollback or an abort has the box running on its old
    daemon: each project's result, entries left with unmapped owners, and
    whether CrowdSec tails Caddy."""
    lines = [f"{k.split(':', 1)[1]}: {v}" for k, v in sorted(j.items.items())
             if k.startswith(f"{prefix}:")]
    failed = [line for line in lines if ": failed" in line]
    left = left_alone(j)
    lines += left
    if left:
        title += f"; files in {len(left)} tree(s) keep owners outside both id ranges"
    crowdsec = crowdsec_tails_caddy()
    if crowdsec:
        print(f"ERROR: {crowdsec}", file=sys.stderr)
        lines.append(f"ERROR: {crowdsec}")
    notify(paths, title + (f"; {len(failed)} project(s) did not come back" if failed else ""),
           "\n".join(lines) or "no project to bring back", component=component, priority=1)
