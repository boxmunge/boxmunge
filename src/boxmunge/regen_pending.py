# SPDX-License-Identifier: Apache-2.0
"""Projects an upgrade apply could not regenerate, in root-only upgrade-root/.

The apply skips a project whose lock stays held (upgrade_exclusions): its
compose.boxmunge.yml stays as an older release wrote it, and this release's
start checks can refuse that overlay the next time its containers start (a
daemon restart by the Docker patch, say). The apply records each such
project here, {project: {"release": ..., "at": ...}}, root's alone, so a
project's hook can neither plant an entry (holding the Docker patch back)
nor clear one.

An entry stands until the project's overlay is written by the running
release (overlay_stamp). A regeneration run as root clears it at once
(compose.prepare_compose_override); one run as deploy, which cannot write
upgrade-root/, is seen by root's next read, which no longer counts it.
`health` (`overlay-regen`) warns for every entry; the Docker patch defers
while there is one.
"""
from __future__ import annotations

import fcntl
import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from boxmunge.lock_file import open_root_lock
from boxmunge.overlay_stamp import read_stamp, running_release
from boxmunge.paths import BoxPaths
from boxmunge.root_record import RecordError, read_json, write_json

__all__ = ["RecordError", "clear", "pending", "record"]

_WHAT = "the pending-regeneration record"


def _entries(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    doc = read_json(paths, paths.regen_pending, _WHAT)
    bad = sorted(n for n, e in doc.items()
                 if not isinstance(e, dict) or not isinstance(e.get("release"), str))
    if bad:
        raise RecordError(f"{paths.regen_pending}: entries without a release: "
                          f"{', '.join(bad)}; repair or remove the file")
    return doc


def _regenerated(paths: BoxPaths, project: str) -> bool:
    """Whether the project is gone, or its overlay was written by the running
    release. An overlay that cannot be read safely proves nothing."""
    if not paths.project_dir(project).is_dir():
        return True
    try:
        stamp = read_stamp(paths, project)
    except OSError:
        return False
    return stamp is not None and stamp.release == running_release()


def pending(paths: BoxPaths) -> dict[str, str]:
    """{project: the release it was not regenerated for} for each entry
    still standing. Raises RecordError, or PermissionError run as deploy."""
    return {name: entry["release"] for name, entry in sorted(_entries(paths).items())
            if not _regenerated(paths, name)}


@contextmanager
def _locked(paths: BoxPaths) -> Iterator[None]:
    """Root's lock around each change: the apply's record and a root
    regeneration's clear never lose each other's entry."""
    fd = open_root_lock(paths, paths.regen_pending_lock)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def record(paths: BoxPaths, names: Iterable[str]) -> None:
    """Record `names` as not regenerated for the running release, keeping
    the earlier entries that still stand."""
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    with _locked(paths):
        standing = {n: e for n, e in _entries(paths).items() if not _regenerated(paths, n)}
        write_json(paths, paths.regen_pending, {
            **standing, **{n: {"release": running_release(), "at": now} for n in names}},
            _WHAT)


def clear(paths: BoxPaths, project: str) -> None:
    """Drop `project`'s entry: its overlay was just regenerated. Run as
    deploy, who cannot write upgrade-root/, nothing is written: the stamp
    the regeneration wrote ends the entry for root's next read."""
    try:
        if project not in _entries(paths):
            return
    except PermissionError:
        return
    with _locked(paths):
        entries = _entries(paths)
        if entries.pop(project, None) is not None:
            write_json(paths, paths.regen_pending, entries, _WHAT)
