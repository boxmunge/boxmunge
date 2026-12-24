# SPDX-License-Identifier: Apache-2.0
"""Which off-site snapshot a rehearsal restores: the newest the remote holds,
or the one asked for. The remote's own list decides, not the box's record of
what it copied: a copy that is gone is what a rehearsal is there to find.
"""
from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from boxmunge.backup import snapshot_time
from boxmunge.backup_evidence import Evidence
from boxmunge.offsite_expiry import remote_join
from boxmunge.recovery import (
    MISSING, SKIPPED, Ended, UnknownSnapshot, could_not_run, evidence as records,
)
from boxmunge.snapshot_trust import sidecar_name
from boxmunge.system_container import RCLONE_CONFIG, SystemContainerError, SystemTools

LIST_TIMEOUT = 120
SYNC_UNIT = "boxmunge-backup-sync.service"
# How long after it was taken a snapshot may wait for its signature. Shorter
# than the 10 hours and more from the night's backup to the weekly
# rehearsal: with a day's grace, a box whose backups are never signed
# off-site would always look as if an upload were going on.
UPLOAD_GRACE = timedelta(hours=6)


@dataclass(frozen=True)
class Chosen:
    name: str
    at: datetime
    size: int
    remote: str      # the remote's directory for the project's snapshots
    listed: frozenset[str]
    newest: bool     # no newer one is there, and none that was copied is gone


def choose(tools: SystemTools, remote: str, project: str, evidence: Evidence,
           snapshot: str | None = None) -> Chosen:
    """Raises Ended when there is nothing to restore, or not yet, and
    UnknownSnapshot when *snapshot* is not on the remote. An unsigned
    snapshot past its grace is chosen all the same, and fails when it is
    opened: an older, signed one would hide that."""
    if evidence.synced_at is None and snapshot is None:
        raise Ended(SKIPPED, "never-synced",
                    f"no backup of {project} has been copied off-site yet")
    where = remote_join(remote, project, "backups")
    sizes = _listed(tools, where)
    dated = {name: at for name in sizes if (at := snapshot_time(Path(name), project))}
    newest = max(dated, key=lambda n: (dated[n], n), default=None)
    # The box says its newest snapshot was copied, so it must be there.
    gone = (evidence.unsynced_since is None and evidence.snapshot is not None
            and evidence.snapshot not in dated)
    if snapshot is not None:
        if snapshot not in dated:
            raise UnknownSnapshot(f"{snapshot} is not on the off-site remote ({where})")
        name = snapshot
    else:
        if newest is None:
            raise Ended(MISSING, "missing",
                        f"the off-site remote holds no backup of {project} ({where})")
        if gone:
            raise Ended(MISSING, "missing",
                        f"{evidence.snapshot} was copied off-site but is no longer on the "
                        f"remote ({where})")
        name = newest
    if sidecar_name(name) not in sizes and (
            records.now() - dated[name] < UPLOAD_GRACE or _sync_running()):
        raise could_not_run("remote", f"{name} has no signature on the off-site remote yet: it "
                                      f"may still be uploading")
    return Chosen(name, dated[name], sizes[name], where, frozenset(sizes),
                  newest=name == newest and not gone)


def _sync_running() -> bool:
    result = subprocess.run(["systemctl", "is-active", SYNC_UNIT], capture_output=True,
                            text=True, check=False, timeout=30)
    state = result.stdout.strip()
    if not state:
        raise could_not_run("box", f"systemctl did not report the state of {SYNC_UNIT}: "
                                   f"{result.stderr.strip()}")
    return state in ("active", "activating", "deactivating", "reloading")


def _listed(tools: SystemTools, where: str) -> dict[str, int]:
    try:
        out = tools.run(["rclone", "lsjson", "--files-only", where, "--config", RCLONE_CONFIG],
                        timeout=LIST_TIMEOUT).stdout
    except SystemContainerError as e:
        if "directory not found" in str(e):   # rclone's word for a remote without the directory
            return {}
        raise could_not_run("remote", f"the off-site remote could not be listed: {e}") from e
    try:
        return {entry["Name"]: int(entry["Size"]) for entry in json.loads(out)}
    except (ValueError, TypeError, KeyError) as e:
        raise could_not_run("remote", f"rclone's list of {where} could not be read: {e}") from e
