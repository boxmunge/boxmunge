# SPDX-License-Identifier: Apache-2.0
"""Root's monthly rotation of the audit log (boxmunge-audit-rotate.timer).

The attribute governs how a file can be opened, not descriptors already
open (api.audit_seal), so rotation never clears it on a log deploy may hold
open while that log still matters. It copies the log instead:

1. copy the sealed active log into a new archive, audit.jsonl.<YYYY-MM-DD>,
   that root creates (root's, group deploy, 0440: no other user can open
   it for writing), set the attribute on it, and check that the name is
   still that file;
2. with logs/ closed to every other user (api.audit_seal.logs_closed), copy
   the lines appended since, check the active name is still the log copied,
   clear its attribute only to remove it, then create, make deploy's and
   seal the new active log, which no other user can have open;
3. once writers that opened the old log before the switch have written
   their line (SETTLE_SECONDS), copy those lines to the archive too;
4. delete archives past the newest AUDIT_ARCHIVES_KEPT, clearing each one's
   attribute first.

Only archives it made count (api.audit_seal.scan_archives: on a host that
can set the attribute, those that carry it), so names deploy planted in
logs/ never push a real archive out of the kept set. A name changed under
rotation fails it as tampering; in step 1 that leaves the active log as it
was, sealed and holding every line. On a host recorded as unable to set the
attribute (api.audit_seal) the attribute steps are skipped. From step 1
until the new log is sealed, a marker in upgrade-root/ says a rotation is
in progress, so a health tick in that window warns instead of erroring
(which would roll back an upgrade in probation). A failed step raises
SealError naming it and its fix; `_audit-rotate` alerts both.

The lines step 3 copies were written around the moment the old log's
attribute was cleared: they are carried over, not vouched for. A writer
that stalls for more than SETTLE_SECONDS between opening the old log and
writing its line loses that line; deploy gains nothing by it, as a writer
can always leave a line unwritten.
"""
from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.fs_tree import beneath
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.api.audit_seal import (
    SEAL_FIX, SealError, archive_owner, audit_locked, check_named, create_in_logs, is_append_only,
    logs_closed, mark_rotating, open_log, own_and_seal, read_unsupported, reopen_logs,
    scan_archives, set_append_only, unmark_rotating,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

AUDIT_ARCHIVES_KEPT = 12
ARCHIVE_MODE = 0o440
RERUN = "sudo systemctl start boxmunge-audit-rotate.service"
# Long enough for a writer that opened the old log just before the switch
# to write and fsync its line (AuditLog.append), so step 3 copies it.
SETTLE_SECONDS = 1.0
_CHUNK = 1 << 20


@contextmanager
def _step(number: int, what: str, fix: str = SEAL_FIX) -> Iterator[None]:
    """Name the step in its failure; *fix* unless the failure has its own."""
    try:
        yield
    except SealError as e:
        raise SealError(f"audit log rotation step {number} ({what}) failed: {e}",
                        fix if e.fix == SEAL_FIX else e.fix) from e
    except OSError as e:
        raise SealError(f"audit log rotation step {number} ({what}) failed: {e}", fix) from e


@dataclass(frozen=True)
class Rotation:
    """The archive made (None: the log was empty, nothing changed), and why
    each archive-named look-alike in logs/ is none (api.audit_seal.scan_archives)."""
    archive: str | None
    look_alikes: list[str] = field(default_factory=list)


def rotate(paths: BoxPaths, today: date) -> Rotation:
    """As root: copy the active audit log to an archive named for *today*
    and start a new sealed one, alone among seals and rotations
    (audit_locked). Raises SealError, whose fix says what to do about that
    failure."""
    with audit_locked(paths):
        reopen_logs(paths)   # logs/ as a killed run left it closed, given back first
        return _rotate(paths, today)


def _rotate(paths: BoxPaths, today: date) -> Rotation:
    attribute = read_unsupported(paths) is None
    active = paths.audit_log
    archive = active.with_name(f"{active.name}.{today.isoformat()}")
    try:
        fd = open_log(active)
    except FileNotFoundError:
        raise SealError(f"{active} is missing, so there is nothing to rotate and every "
                        f"audited call is refused") from None
    try:
        if os.fstat(fd).st_size == 0:
            return Rotation(None)
        _check_ready(fd, active, archive, attribute=attribute)
        mark_rotating(paths, archive.name)   # health warns while the log is switched
        try:
            out = _archive(fd, archive, attribute=attribute)
            try:
                try:
                    _switch(paths, fd, out, active, attribute=attribute)
                finally:
                    if os.fstat(fd).st_nlink == 0:   # removed: its last lines go to the archive
                        _late_lines(fd, out, archive)
            finally:
                os.close(out)
        finally:
            unmark_rotating(paths)
    finally:
        os.close(fd)
    with _step(4, f"delete archives past the newest {AUDIT_ARCHIVES_KEPT}"):
        found = scan_archives(paths, attribute=attribute, today=today)
        for name in found.archives[AUDIT_ARCHIVES_KEPT:]:
            _delete(paths.logs / name, attribute=attribute)
    return Rotation(archive.name, found.look_alikes)


def _check_ready(fd: int, active: Path, archive: Path, *, attribute: bool) -> None:
    """Before anything changes: the archive name is free, and the active log
    (open as *fd*) is sealed, so the copy is of lines no one rewrote."""
    if os.path.lexists(archive):
        raise SealError(
            f"audit log rotation step 1 (copy the log to {archive.name}) refused: {archive} "
            f"already exists. Nothing was changed",
            fix=f"move {archive} aside (sudo chattr -a {archive}; sudo mv {archive} "
                f"{archive}.old), then run: {RERUN}")
    if attribute:
        with _step(1, f"check {active.name} is sealed"):
            if not is_append_only(fd):
                raise SealError(f"{active} does not carry the append-only attribute, so what "
                                f"it holds is not vouched for. Nothing was changed",
                                fix=f"{SEAL_FIX}, then run: {RERUN}")


def _archive(fd: int, archive: Path, *, attribute: bool) -> int:
    """Step 1: the sealed log (open as *fd*) copied to *archive*, a file root
    creates, owns and seals, checked to be the file at that name. Returns
    it open for appending (step 3). On failure the active log is unchanged."""
    swapped = (f"the active log is unchanged and still sealed. {archive} is not the archive "
               f"rotation made: investigate it, remove it (sudo rm -f {archive}), then run: "
               f"{RERUN}")
    unchanged = f"the active log is unchanged and still sealed; fix the cause, then run: {RERUN}"
    with _step(1, f"copy the log to {archive.name}", unchanged), \
            beneath(archive) as (logs, _):
        out = create_in_logs(logs, archive, os.O_WRONLY | os.O_APPEND, ARCHIVE_MODE,
                             fix=swapped)
        try:
            os.fchown(out, *archive_owner())
            os.fchmod(out, ARCHIVE_MODE)
            _copy(fd, out)
            os.fsync(out)
            if attribute:
                set_append_only(out, True, where=archive)
            check_named(out, logs, archive, fix=swapped)
            os.fsync(logs)
        except BaseException:
            _discard(out, logs, archive)
            os.close(out)
            raise
    return out


def _discard(out: int, logs: int, archive: Path) -> None:
    """Remove step 1's unfinished copy, when the name is still it: the active
    log, unchanged, holds every line it does."""
    try:
        check_named(out, logs, archive)
    except SealError:
        return   # not the copy: the error being raised names it
    os.unlink(archive.name, dir_fd=logs)


def _switch(paths: BoxPaths, fd: int, out: int, active: Path, *, attribute: bool) -> None:
    """Step 2, with logs/ closed, so no other user can open, create or
    rename a name in it: the lines appended since step 1 copied while the
    log is still sealed, then the old log (open as *fd*, checked to be the
    file at *active*) removed, and a new one created and sealed there."""
    with _step(2, "switch to a new active log"), logs_closed(paths) as logs:
        _copy(fd, out)
        os.fsync(out)
        check_named(fd, logs, active)
        if attribute:   # only so it can be removed: its lines are in the sealed archive
            set_append_only(fd, False, where=active)
        os.unlink(active.name, dir_fd=logs)
        if os.fstat(fd).st_nlink != 0:
            raise SealError(f"the old {active.name} still has another name after its removal: "
                            f"tampering")
        new = create_in_logs(logs, active, os.O_RDONLY, 0o600)
        try:
            own_and_seal(new, active, attribute=attribute)
            check_named(new, logs, active)
        finally:
            os.close(new)


def _late_lines(fd: int, out: int, archive: Path) -> None:
    """Step 3: what writers that opened the old log before the switch wrote
    to it, appended to the archive."""
    with _step(3, f"copy the lines written during the switch to {archive.name}"):
        time.sleep(SETTLE_SECONDS)
        _copy(fd, out)
        os.fsync(out)


def _copy(src: int, dst: int) -> None:
    """Append to *dst* the bytes of *src* past *dst*'s size, as far as *src*
    reaches now. *dst* holds only what was copied from *src*."""
    offset, end = os.fstat(dst).st_size, os.fstat(src).st_size
    while offset < end:
        chunk = os.pread(src, min(_CHUNK, end - offset), offset)
        if not chunk:
            raise SealError(f"the audit log shrank to {offset} bytes while it was copied "
                            f"(it was {end}): tampering")
        written = 0
        while written < len(chunk):
            written += os.write(dst, chunk[written:])
        offset += len(chunk)


def _delete(path: Path, *, attribute: bool) -> None:
    if attribute:
        try:
            fd = open_log(path)
        except SealError as e:
            raise SealError(str(e), fix=f"remove it (sudo rm {path}); the next rotation "
                                        f"deletes the old archives") from e
        try:
            set_append_only(fd, False, where=path)
        finally:
            os.close(fd)
    unlink_nofollow(path)
