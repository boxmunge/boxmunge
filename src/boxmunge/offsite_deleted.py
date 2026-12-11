# SPDX-License-Identifier: Apache-2.0
"""The projects this box deleted, for off-site expiry.

A project missing from projects/ is not evidence that it was deleted: the
box may have been rebuilt against the same remote with only some projects
restored, or another box may write the same remote path. So off-site expiry
removes a project's newest snapshots only when this box recorded deleting
it: project-delete writes state/backup/offsite-deleted/<project>.json
({"deleted_at": ...}), and backup-sync removes it once that project has
nothing left off-site, or once the project is back on the box.

The directory is deploy-writable (backup-sync, as deploy, removes markers
that root's project-delete wrote), so only the names are trusted, and only
those that are valid project names and plain files; contents are never read.
"""
from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.fs_nofollow import mkdir_p_deploy, unlink_nofollow
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_storage_project_name
from boxmunge.state import write_state

DIRECTORY = "offsite-deleted"   # in state/backup
_SUFFIX = ".json"


def _directory(paths: BoxPaths) -> Path:
    return paths.backup_state / DIRECTORY


def deletion_record(paths: BoxPaths, project: str) -> Path:
    validate_storage_project_name(project)
    return _directory(paths) / f"{project}{_SUFFIX}"


def record_deleted(paths: BoxPaths, project: str) -> None:
    """project-delete: this box deleted `project`. Raises OSError."""
    record = deletion_record(paths, project)
    mkdir_p_deploy(record.parent)
    write_state(record, {"deleted_at": datetime.now(timezone.utc).isoformat()})


def recorded_deleted(paths: BoxPaths) -> set[str]:
    """The projects this box recorded deleting. Raises OSError when the
    record cannot be listed (a missing one is empty)."""
    directory = _directory(paths)
    try:
        entries = os.listdir(directory)
    except FileNotFoundError:
        return set()
    names = set()
    for entry in entries:
        project = entry.removesuffix(_SUFFIX)
        if project == entry:
            continue
        try:
            validate_storage_project_name(project)
            if not stat.S_ISREG(os.lstat(directory / entry).st_mode):
                continue
        except (InvalidProjectName, FileNotFoundError):
            continue
        names.add(project)
    return names


def forget_deleted(paths: BoxPaths, project: str) -> None:
    """The project's deletion needs no more off-site expiry. Raises OSError."""
    unlink_nofollow(deletion_record(paths, project), missing_ok=True)
