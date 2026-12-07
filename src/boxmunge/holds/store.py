# SPDX-License-Identifier: Apache-2.0
"""Root's record of the preservation holds: upgrade-root/holds.json.

Kept through root_record, like the other records that decide what a root
job does: in the directory that is root's alone (0700), the file 0600,
written atomically, read without following a link. Ended holds stay in it
with their end time and operator, so it is also the history.

A record that is missing means no hold was ever started. One that cannot be
read or is not exactly as boxmunge writes it raises HoldStateError: callers
that prune must then prune nothing (fail safe), never take it for "no holds".
A caller that is not root gets PermissionError (deploy cannot see holds).
"""
from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from boxmunge import root_record
from boxmunge.holds.model import Hold, HoldError
from boxmunge.holds.offsite_mirror import write_mirror
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths

WHAT = "the preservation holds record"
VERSION = 1


class HoldStateError(Exception):
    """The holds record cannot be read or trusted."""


def record_path(paths: BoxPaths) -> Path:
    return paths.upgrade_root / "holds.json"


def lock_path(paths: BoxPaths) -> Path:
    return paths.upgrade_root / "holds.lock"


def load(paths: BoxPaths) -> tuple[Hold, ...]:
    """Every hold, open and ended, oldest first. Raises HoldStateError, or
    PermissionError for a caller that is not root."""
    path = record_path(paths)
    try:
        doc = root_record.read_json(paths, path, WHAT)
    except root_record.RecordError as e:
        raise HoldStateError(str(e)) from e
    if not doc:
        if os.path.lexists(path):
            raise HoldStateError(f"{path} is empty, not as boxmunge writes it")
        return ()
    if set(doc) != {"version", "holds"} or doc["version"] != VERSION \
            or not isinstance(doc["holds"], list):
        raise HoldStateError(f"{path} is not a version {VERSION} holds record")
    try:
        now = datetime.now(timezone.utc)
        holds = tuple(Hold.from_doc(entry, now) for entry in doc["holds"])
    except HoldError as e:
        raise HoldStateError(f"{path}: {e}") from e
    if len({h.id for h in holds}) != len(holds):
        raise HoldStateError(f"{path} lists a hold id twice")
    return holds


def save(paths: BoxPaths, holds: tuple[Hold, ...]) -> None:
    """Write the record, and off-site expiry's mirror of it (offsite_mirror):
    first for the holds before and after together, so a failure there
    changes nothing and no moment mirrors fewer holds than the record has;
    then for the new holds alone. Raises OSError (the record unchanged when
    the first mirror write fails)."""
    before = load(paths)
    write_mirror(paths, before + holds)
    root_record.write_json(paths, record_path(paths),
                           {"version": VERSION, "holds": [h.to_doc() for h in holds]}, WHAT)
    try:
        write_mirror(paths, holds)
    except OSError as e:   # the mirror still keeps what was held: never less
        log_warning("hold", f"the off-site holds mirror was not narrowed after a hold "
                            f"change ({e}); the next retention-apply rewrites it", paths)


@contextmanager
def locked(paths: BoxPaths) -> Iterator[None]:
    """Hold the record's lock (a change reads, then writes, under it)."""
    root_record.dir_ok(paths, create=True, what=WHAT)
    fd = open_root_lock(paths, lock_path(paths))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
