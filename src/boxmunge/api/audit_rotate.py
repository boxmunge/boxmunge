# SPDX-License-Identifier: Apache-2.0
"""Root's monthly rotation of the audit log (boxmunge-audit-rotate.timer).

An append-only file cannot be renamed or deleted, so rotation clears the
attribute on the active log, moves it to audit.jsonl.<YYYY-MM-DD>, sets the
attribute on that archive, opens (or adopts) a new active log and seals it,
then deletes archives past the newest AUDIT_ARCHIVES_KEPT, clearing each one's
attribute first. Only archives it made count (api.audit_seal.scan_archives:
on a host that can set the attribute, those that carry it), so names deploy
planted in logs/ never push a real archive out of the kept set. On a host recorded as unable to set the attribute
(api.audit_seal) the attribute steps are skipped. From step 1 until the new
log is sealed, a marker in upgrade-root/ says a rotation is in progress, so a
health tick in that window warns instead of erroring (which would roll back
an upgrade in probation). A failed step raises SealError naming it and its
fix; `_audit-rotate` alerts both.

The attribute is off for the move, so deploy-level code could truncate or
rewrite the month's log in that window. Rotation therefore hashes the log
through its descriptor before clearing the attribute and, once the archive
is sealed, checks that its first bytes (the size then) still hash the same.
Lines appended meanwhile are accepted; anything else raises SealError.
"""
from __future__ import annotations

import hashlib
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.fs_tree import rename_nofollow
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.api.audit_seal import (
    SEAL_FIX, SealError, mark_rotating, open_log, own_and_seal, read_unsupported, scan_archives,
    set_append_only, unmark_rotating,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

AUDIT_ARCHIVES_KEPT = 12
RERUN = "sudo systemctl start boxmunge-audit-rotate.service"


@contextmanager
def _step(number: int, what: str) -> Iterator[None]:
    try:
        yield
    except SealError as e:
        raise SealError(f"audit log rotation step {number} ({what}) failed: {e}", e.fix) from e
    except OSError as e:
        raise SealError(f"audit log rotation step {number} ({what}) failed: {e}") from e


@dataclass(frozen=True)
class Rotation:
    """The archive made (None: the log was empty, nothing changed), and why
    each archive-named look-alike in logs/ is none (api.audit_seal.scan_archives)."""
    archive: str | None
    look_alikes: list[str] = field(default_factory=list)


def rotate(paths: BoxPaths, today: date) -> Rotation:
    """As root: move the active audit log to an archive named for *today*
    and start a new sealed one. Raises SealError, whose fix says what to do
    about that failure. A failure after the move leaves the marker naming
    the archive, so `_audit-seal` (the fix) seals that archive, and only
    that one of the unsealed archive names."""
    attribute = read_unsupported(paths) is None
    active = paths.audit_log
    archive = active.with_name(f"{active.name}.{today.isoformat()}")
    try:
        fd = open_log(active, create=False)
    except FileNotFoundError:
        raise SealError(f"{active} is missing, so there is nothing to rotate and every "
                        f"audited call is refused") from None
    try:
        if os.fstat(fd).st_size == 0:
            return Rotation(None)
        if os.path.lexists(archive):
            raise SealError(
                f"audit log rotation step 2 (move to {archive.name}) refused: {archive} "
                f"already exists. Nothing was changed",
                fix=f"move {archive} aside (sudo chattr -a {archive}; sudo mv {archive} "
                    f"{archive}.old), then run: {RERUN}")
        mark_rotating(paths, archive.name, fd)   # health warns while the log is moved aside
        before = _Content.of(fd)   # the attribute is still set: this is the record
        try:
            _move(fd, active, archive, attribute=attribute)
        except BaseException:
            unmark_rotating(paths)
            raise
        if attribute:   # a failure from here keeps the marker, naming the archive
            # The size is the archive's, post-move, by necessity: the seal matches the
            # marker's size, and lines may have been appended. It does not vouch for the
            # content: `verify` below guards the pre-clear bytes.
            mark_rotating(paths, archive.name, fd)
            with _step(3, f"set the attribute on {archive.name}"):
                set_append_only(fd, True, where=archive)
            with _step(3, f"verify {archive.name} is the log as it was"):
                before.verify(fd, archive)
    finally:
        os.close(fd)
    try:
        with _step(4, "open and seal the new active log"):
            new = open_log(active, create=True)   # adopts one a writer made meanwhile
            try:
                own_and_seal(new, active, attribute=attribute)
            finally:
                os.close(new)
    finally:
        unmark_rotating(paths)
    with _step(5, f"delete archives past the newest {AUDIT_ARCHIVES_KEPT}"):
        found = scan_archives(paths, attribute=attribute, today=today)
        for name in found.archives[AUDIT_ARCHIVES_KEPT:]:
            _delete(paths.logs / name, attribute=attribute)
    return Rotation(archive.name, found.look_alikes)


@dataclass(frozen=True)
class _Content:
    """The size and sha256 of the active log's content before the attribute
    is cleared, to check the sealed archive against."""
    size: int
    sha256: str

    @classmethod
    def of(cls, fd: int, size: int | None = None) -> _Content:
        size = os.fstat(fd).st_size if size is None else size
        h = hashlib.sha256()
        offset = 0
        while offset < size:
            chunk = os.pread(fd, min(1 << 20, size - offset), offset)
            if not chunk:
                break
            h.update(chunk)
            offset += len(chunk)
        return cls(offset, h.hexdigest())

    def verify(self, fd: int, archive: Path) -> None:
        """The archive's first *size* bytes must be this content; appended
        lines are fine. Call once the archive is sealed, so it cannot change."""
        if _Content.of(fd, self.size) != self:
            raise SealError(
                f"{archive.name} does not begin with the {self.size} bytes the audit log held "
                f"before rotation cleared its attribute: it was truncated or rewritten while "
                f"the attribute was off (tampering). The archive is sealed as it is now",
                fix=f"treat the box as compromised: investigate {archive}, restore the "
                    f"month's record from backups or the off-box copy, and do not trust it. "
                    f"Then run: {SEAL_FIX} (it re-creates the active log; every audited "
                    f"call is refused until then)")


def _move(fd: int, active: Path, archive: Path, *, attribute: bool) -> None:
    """Steps 1 and 2: the active log, open as *fd*, becomes *archive*."""
    if attribute:
        with _step(1, "clear the attribute on the active log"):
            set_append_only(fd, False, where=active)
    with _step(2, f"move to {archive.name}"):
        rename_nofollow(active, archive)


def _delete(path: Path, *, attribute: bool) -> None:
    if attribute:
        try:
            fd = open_log(path, create=False)
        except SealError as e:
            raise SealError(str(e), fix=f"remove it (sudo rm {path}); the next rotation "
                                        f"deletes the old archives") from e
        try:
            set_append_only(fd, False, where=path)
        finally:
            os.close(fd)
    unlink_nofollow(path)
