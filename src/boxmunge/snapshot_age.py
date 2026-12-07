# SPDX-License-Identifier: Apache-2.0
"""backup_max_age: local snapshots of any kind expire by age.

The nightly backup (backup-all) applies it after its backups and their
count-based prune, to each project whose backup did not fail, under the
project lock (one held by another operation waits for the next night).
Every snapshot named for a time older than backup_max_age goes, with its
signature (remove_snapshot), except the project's newest snapshot, its newest signed one, and any
snapshot a rollback or the next deploy is paired with (snapshot_pairings).
Age is measured back from the project's newest snapshot when the clock is
later than that, so a clock that jumps ahead, or a project that stopped
being backed up, never loses the history max_age spans before its newest.
"Signed" means its `.sig` file is there; it is not verified here. Unset
leaves the count-based prune alone in charge.

Nothing is expired while any snapshot of the project is named ahead of the
clock (the names no longer say which are oldest), or while a pairing
record cannot be read; each is said, as the count-based prune says it. A
wrong backup_max_age expires nothing and fails the run, never read as
unset; a config that cannot be loaded at all is said and expires nothing
(host-config reports it; the backups themselves do not need it).
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from boxmunge.backup import AHEAD_SLACK, dated_snapshots, remove_snapshot, sidecar_path, utc_now
from boxmunge.config import ConfigError, read_config
from boxmunge.config_values import among
from boxmunge.fileutil import LockError, project_lock
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.release import ReleaseStateError
from boxmunge.retention_config import parse_age
from boxmunge.snapshot_pairings import paired_snapshots
from boxmunge.state import StateError


SETTING = "backup_max_age"


def expire_projects(paths: BoxPaths, projects: list[str]) -> bool:
    """backup-all's age expiry over `projects`. False when it failed (said
    and logged): a wrong setting, or a snapshot that could not be removed."""
    try:
        config, problems = read_config(paths)
    except ConfigError as e:
        _warn(paths, None, f"Old backups were not expired by age ({SETTING}): the host "
                           f"config cannot be loaded: {e}")
        return True
    wrong = among(problems, (SETTING,))
    if wrong:
        _error(paths, None, f"Old backups were not expired by age: {wrong[0].message}")
        return False
    max_age = _max_age(config)
    if max_age is None:
        return True
    ok = True
    for project in projects:
        try:
            with project_lock(project, paths):
                expired = prune_aged(paths, project, max_age)
        except LockError:
            print(f"  {project}: busy, old backups are expired by age next night")
            continue
        except OSError as e:
            _error(paths, project, f"Expiring old backups of {project} by age failed: {e}")
            ok = False
            continue
        if expired:
            message = f"Expired {len(expired)} backup(s) older than {max_age.days} days"
            print(f"  {project}: {message}")
            log_operation("backup", message, paths, project=project)
    return ok


def _max_age(config: dict[str, Any]) -> timedelta | None:
    value = config.get(SETTING)
    return None if value is None else parse_age(value)


def _signed(path: Path) -> bool:
    return os.path.lexists(sidecar_path(path))


def prune_aged(paths: BoxPaths, project: str, max_age: timedelta,
               now: datetime | None = None) -> list[Path]:
    """Remove the project's snapshots older than max_age (see module).
    Returns what was removed."""
    now = now or utc_now()
    snapshots = dated_snapshots(paths.project_backups(project), project)
    if not snapshots:
        return []
    if any(at - now > AHEAD_SLACK for at, _kind, _path in snapshots):
        return _not_expiring(paths, project, "a snapshot is dated ahead of the clock, so "
                                             "the names no longer say which are oldest")
    try:
        keep = paired_snapshots(paths, project)
    except (ReleaseStateError, StateError) as e:
        return _not_expiring(paths, project, f"which snapshot a rollback is paired with "
                                             f"cannot be read ({e})")
    keep.add(snapshots[-1][2].name)
    signed = [path for _at, _kind, path in snapshots if _signed(path)]
    if signed:
        keep.add(signed[-1].name)
    since = min(now, snapshots[-1][0])   # a clock jumped ahead never shrinks the history
    expired = [path for at, _kind, path in snapshots
               if since - at > max_age and path.name not in keep]
    for path in expired:
        remove_snapshot(path)
    return expired


def _not_expiring(paths: BoxPaths, project: str, why: str) -> list[Path]:
    _warn(paths, project, f"Not expiring old backups of {project} ({SETTING}): {why}")
    return []


def _warn(paths: BoxPaths, project: str | None, message: str) -> None:
    print(f"  WARN: {message}.", file=sys.stderr)
    log_warning("backup", message, paths, project=project)


def _error(paths: BoxPaths, project: str | None, message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    log_error("backup", message, paths, project=project)
