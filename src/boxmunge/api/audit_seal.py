# SPDX-License-Identifier: Apache-2.0
"""The audit log's append-only attribute, and root's seal of the log.

logs/audit.jsonl is deploy's (apid, the CLI and MCP all write it as deploy),
mode 0640, with the filesystem's append-only attribute (`chattr +a`): every
writer can append, and none, its owner included, can truncate, rewrite,
rename or delete it. Only root can set or clear the attribute. install runs
`boxmunge-server _audit-seal` (seal) to make the log so; the monthly rotation
(api.audit_rotate) copies it to a sealed archive and starts a new one.

The attribute governs how a file can be opened, not descriptors already
open. So root never clears it on a log deploy may hold open (except to
remove one whose lines are already in a sealed copy), and never leaves one
deploy could open without it: a new log is created, made
deploy's and sealed while logs/ is closed to every other user
(logs_closed), and one that is already deploy's, 0640 and sealed is left
alone.

Some hosts cannot set the attribute at all: a filesystem without it, or a
container whose root lacks CAP_LINUX_IMMUTABLE. There the seal records why in
upgrade-root/audit-append-unsupported and leaves the log deploy's, 0640,
without it: the box installs, and `health` warns. On every other host a log
without the attribute is an error, except while a rotation, which marks
itself in upgrade-root/audit-rotating, is switching to the new log.

logs/ is deploy's, so every name there is opened without following a link
(fs_nofollow). The records are in root-only upgrade-root/, so deploy cannot
put one there, and each still counts only when root owns it.
"""
from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
import struct
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.api.audit import AUDIT_MODE
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow, unlink_nofollow
from boxmunge.fs_walk import deploy_ids, open_dir_path, running_as_root
from boxmunge.lock_file import open_root_lock

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_APPEND_FL = 0x20
SEAL_FIX = "sudo boxmunge-server _audit-seal"
RECORD_MODE = 0o600
RECORD_LIMIT_BYTES = 4096
# A rotation takes seconds; a marker older than this was left by one that
# was killed, and is ignored.
ROTATION_MARKER_FRESH_SECONDS = 600
# logs/ while root creates and seals a log in it (logs_closed).
LOGS_CLOSED_MODE = 0o700
# How long a seal or rotation waits for another to finish (audit_locked).
AUDIT_LOCK_WAIT_SECONDS = 120

# The kernel boundary, a seam: tests replace it, as the ioctls need Linux and,
# to set +a, CAP_LINUX_IMMUTABLE.
_ioctl = fcntl.ioctl


class SealError(Exception):
    """The audit log could not be sealed, checked or rotated. *fix* is what
    the operator runs (or does) about this failure."""

    def __init__(self, message: str, fix: str = SEAL_FIX) -> None:
        super().__init__(message)
        self.fix = fix


class NotPlainLog(SealError):
    """The name is a link, a FIFO or a file with another hard link, so no
    seal or rotation made it: something put it in logs/."""


class AppendUnsupported(SealError):
    """This host cannot set the append-only attribute at all."""

    def __init__(self, message: str, errno_name: str, filesystem: Path) -> None:
        super().__init__(message)
        self.errno_name = errno_name
        self.filesystem = filesystem


def _root_owner() -> tuple[int, int]:
    """The owner the unsupported record must have (a seam for tests)."""
    return 0, 0


def archive_day(name: str, active: str) -> date | None:
    """The day of the archive *name* (<active>.<YYYY-MM-DD>, a real calendar
    day), or None when it is not of that form: audit.jsonl.2026-13-45 is no
    archive."""
    match = re.fullmatch(rf"{re.escape(active)}\.(\d{{4}}-\d{{2}}-\d{{2}})", name)
    try:
        return None if match is None else date.fromisoformat(match.group(1))
    except ValueError:
        return None


@dataclass(frozen=True)
class ArchiveScan:
    """The audit log's archives in logs/, newest first, and, for every
    archive-named entry that is none, why (*look_alikes*)."""
    archives: list[str]
    look_alikes: list[str]


# What to do about each kind of look-alike ({where} is its path).
REMOVE = "It is not an archive; remove it: sudo rm {where}"
REMOVE_UNLESS = "Remove it if it is not an archive: sudo rm {where}"
LOST = ("It may be a real archive that lost the attribute in a copy or restore (rsync, "
        "tar, cp, a backup restore): if so, set it again with sudo chattr +a {where}; if "
        "not, remove it: sudo rm {where}")
# A plain file that is not root's: since 0.12 rotation makes every archive root's.
LOST_BEFORE = ("Rotation makes every archive root's since boxmunge 0.12, so this one is a "
               "real archive only if it is dated before this box ran 0.12 and lost the "
               "attribute in a copy or restore: then set it again with sudo chattr +a "
               "{where}. Otherwise it is not an archive; remove it: sudo rm {where}")


def scan_archives(paths: BoxPaths, *, attribute: bool, today: date) -> ArchiveScan:
    """Which names in logs/ are archives rotation made. deploy can create any
    name there, but cannot set the append-only attribute, so on a host that
    can set it an archive is an archive-named plain file that carries it
    (rotation seals each one before it changes the active log). Anything else of an
    archive's name (a plain file without the attribute, a link, a FIFO, a
    second hard link) is a look-alike: never counted, sealed or deleted,
    only reported. On a host that cannot set the attribute, deploy can
    delete archives anyway; there an archive is a plain file dated no later
    than *today* (UTC, as rotation names them). Raises SealError."""
    active = paths.audit_log.name
    form = re.compile(rf"{re.escape(active)}\.\d{{4}}-\d{{2}}-\d{{2}}")
    names = sorted((n for n in os.listdir(paths.logs) if form.fullmatch(n)), reverse=True)
    found: list[str] = []
    look_alikes: list[tuple[Path, str, str]] = []
    for name in names:
        where = paths.logs / name
        day = archive_day(name, active)
        if day is None:
            look_alikes.append((where, f"{where} is dated on a day that does not exist, so no "
                                       f"rotation made it", REMOVE))
            continue
        if not attribute and day > today:
            look_alikes.append((where, f"{where} is dated after today, so no rotation made it",
                                REMOVE_UNLESS))
            continue
        try:
            fd = open_log(where)
        except FileNotFoundError:
            continue  # removed since the listing
        except NotPlainLog as e:
            # A link or FIFO is no archive; a file with another hard link may be one.
            try:
                linked = stat.S_ISREG(os.lstat(where).st_mode)
            except FileNotFoundError:
                continue  # removed since the open
            look_alikes.append((where, str(e).removesuffix(" Remove it so it can be recreated."),
                                REMOVE_UNLESS if linked else REMOVE))
            continue
        try:
            sealed = _is_archive(fd, where, attribute=attribute)
            roots = os.fstat(fd).st_uid == _root_owner()[0]
        finally:
            os.close(fd)
        if not sealed:
            look_alikes.append((where, f"{where} is a plain file without the append-only "
                                       f"attribute, so it is not known to be one rotation made "
                                       f"(deploy can create files in {paths.logs})",
                                LOST if roots else LOST_BEFORE))
            continue
        found.append(name)
    return ArchiveScan(found, [
        f"{why.rstrip('.')}. It was not counted, sealed or deleted. {advice.format(where=where)}"
        for where, why, advice in look_alikes])


def _is_archive(fd: int, where: Path, *, attribute: bool) -> bool:
    if not attribute:
        return True
    try:
        return is_append_only(fd)
    except OSError as e:
        raise _attribute_error(e, "read", where) from e


def is_append_only(fd: int) -> bool:
    """Whether the open file carries the append-only attribute. Raises OSError."""
    flags = struct.unpack("i", _ioctl(fd, FS_IOC_GETFLAGS, struct.pack("i", 0)))[0]
    return bool(flags & FS_APPEND_FL)


def _attribute_error(e: OSError, doing: str, where: Path) -> SealError:
    name = errno.errorcode.get(e.errno or 0, str(e.errno))
    if e.errno in (errno.EOPNOTSUPP, errno.ENOTTY):
        return AppendUnsupported(
            f"the filesystem under {where.parent} does not support the append-only "
            f"attribute ({name}: {e.strerror})", name, where.parent)
    if e.errno == errno.EPERM and running_as_root():
        return AppendUnsupported(
            f"root may not set the append-only attribute on the filesystem under "
            f"{where.parent} ({name}: {e.strerror}; a container without "
            f"CAP_LINUX_IMMUTABLE does this)", name, where.parent)
    return SealError(f"cannot {doing} the append-only attribute of {where} ({name}: {e.strerror})")


def set_append_only(fd: int, on: bool, *, where: Path) -> None:
    """Set or clear the append-only attribute of the open file *where*, then
    read it back. Raises AppendUnsupported when this host cannot set it at
    all (EOPNOTSUPP, ENOTTY, or EPERM for root), SealError otherwise."""
    doing = "set" if on else "clear"
    try:
        flags = struct.unpack("i", _ioctl(fd, FS_IOC_GETFLAGS, struct.pack("i", 0)))[0]
        wanted = flags | FS_APPEND_FL if on else flags & ~FS_APPEND_FL
        if wanted != flags:
            _ioctl(fd, FS_IOC_SETFLAGS, struct.pack("i", wanted))
        now = is_append_only(fd)
    except OSError as e:
        raise _attribute_error(e, doing, where) from e
    if now != on:
        raise SealError(f"the append-only attribute of {where} did not {doing}: "
                        f"it reads {'set' if now else 'clear'} afterwards")


def own_and_seal(fd: int, where: Path, *, attribute: bool) -> None:
    """Make the open file *where* deploy's and 0640, with the attribute when
    *attribute*. One that is already so is left alone: its attribute is
    never cleared, so no descriptor deploy opens meanwhile can write it.
    chown and chmod are refused on an append-only file, so for one that is
    not deploy's and 0640 it is cleared for them first. Raises SealError."""
    owner = deploy_ids()
    if owner is None:
        raise SealError(f"there is no deploy user to own {where}; run install.sh")
    st = os.fstat(fd)
    if (st.st_uid, st.st_gid) == owner and stat.S_IMODE(st.st_mode) == AUDIT_MODE:
        if attribute:
            set_append_only(fd, True, where=where)   # sets it when missing, never clears it
        return
    if attribute:
        set_append_only(fd, False, where=where)
    try:
        os.fchown(fd, *owner)
        os.fchmod(fd, AUDIT_MODE)
    except OSError as e:
        raise SealError(f"cannot make {where} deploy's and 0640: {e}") from e
    if attribute:
        set_append_only(fd, True, where=where)


def open_log(path: Path) -> int:
    """A read-only descriptor of the audit log (or an archive), never through
    a link, a FIFO or a file with a second hard link. Raises SealError; a
    missing file raises FileNotFoundError."""
    try:
        return open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        raise
    except NotPlainFileError as e:
        raise NotPlainLog(str(e)) from e
    except OSError as e:
        raise SealError(str(e)) from e


def create_in_logs(logs: int, where: Path, flags: int, mode: int, *,
                   fix: str | None = None) -> int:
    """Create *where* (a name in logs/, open as *logs*) as a new file: one
    already there, whoever made it, is refused, never adopted (*fix* says
    what to do then). Raises SealError."""
    try:
        return os.open(where.name, flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                       mode, dir_fd=logs)
    except FileExistsError:
        raise SealError(f"{where} appeared while root was creating it, so it is not a file "
                        f"root made; refusing to use it. Nothing in it was trusted",
                        fix=fix or f"investigate and remove {where}, then run: {SEAL_FIX}"
                        ) from None
    except OSError as e:
        raise SealError(f"cannot create {where}: {e}") from e


def archive_owner() -> tuple[int, int]:
    """The owner of an archive rotation makes: root, group deploy (so deploy
    can read it). Raises SealError without a deploy user."""
    owner = deploy_ids()
    if owner is None:
        raise SealError("there is no deploy user to read the audit log's archives; run install.sh")
    return _root_owner()[0], owner[1]


def check_named(fd: int, logs: int, where: Path, *, fix: str = SEAL_FIX) -> None:
    """*where* (a name in logs/, open as *logs*) must be the file open as
    *fd*, by device and inode, with no other link. Call once that file
    carries the attribute (or logs/ is closed), so the answer cannot change.
    Raises SealError naming the change as tampering, with *fix*."""
    held = os.fstat(fd)
    try:
        named = os.stat(where.name, dir_fd=logs, follow_symlinks=False)
    except FileNotFoundError:
        named = None
    if (named is None or (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino)
            or held.st_nlink != 1):
        raise SealError(f"{where} is no longer the file root opened (it was removed, replaced "
                        f"or linked elsewhere meanwhile): tampering", fix=fix)


@contextmanager
def logs_closed(paths: BoxPaths) -> Iterator[int]:
    """A descriptor of logs/, made root's and 0700 for the block and then
    given back its owner and mode. Closed, no other user can look up, open,
    create, rename or remove any name in it (deploy, no longer its owner,
    cannot open it again), so a file root creates and seals in the block is
    never open to deploy before it carries the attribute. A writer that
    meets it closed fails, as on a missing log, for the moment it lasts. The
    owner and mode are recorded first (upgrade-root/audit-logs-closed), so
    a seal after a run killed in the block gives logs/ back (reopen_logs).
    Raises SealError."""
    try:
        fd = open_dir_path(paths.logs)
    except OSError as e:
        raise SealError(f"cannot open {paths.logs}: {e}") from e
    try:
        if os.path.lexists(paths.audit_logs_closed):
            raise SealError(f"{paths.audit_logs_closed} says a root run left {paths.logs} closed; "
                            f"refusing to close it again over that")
        st = os.fstat(fd)
        _write_root_record(paths, paths.audit_logs_closed,
                           f"{st.st_uid} {st.st_gid} {stat.S_IMODE(st.st_mode):o}\n")
        try:
            os.fchown(fd, *_root_owner())
            os.fchmod(fd, LOGS_CLOSED_MODE)
        except OSError as e:
            _give_back(fd, paths, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
            raise SealError(f"cannot close {paths.logs} to other users: {e}") from e
        try:
            yield fd
        finally:
            _give_back(fd, paths, st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    finally:
        os.close(fd)


def _give_back(fd: int, paths: BoxPaths, uid: int, gid: int, mode: int) -> None:
    """logs/ (open as *fd*) to its owner and mode again, then drop the record."""
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, uid, gid)
    except OSError as e:
        raise SealError(f"cannot give {paths.logs} back to uid {uid} with mode {mode:o}: {e}. "
                        f"Every write to it is refused until then") from e
    _remove(paths.audit_logs_closed)


def reopen_logs(paths: BoxPaths) -> None:
    """Give logs/ back the owner and mode logs_closed recorded, when a run
    was killed with it closed. Call holding the audit lock (audit_locked):
    a record found then is a dead run's, as every run that writes one holds
    that lock until it removes it. Without a record, nothing to do. A
    record root does not own, or that is not one, raises SealError."""
    path = paths.audit_logs_closed
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return
    except OSError as e:
        raise SealError(f"{e}. Remove it and run as root: {SEAL_FIX}") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        data = f.read(RECORD_LIMIT_BYTES + 1)
    fields = data.decode("utf-8", errors="replace").split()
    if ((st.st_uid, st.st_gid) != _root_owner() or len(data) > RECORD_LIMIT_BYTES
            or len(fields) != 3
            or not all(x.isdigit() for x in fields[:2])
            or not all(c in "01234567" for c in fields[2])):
        raise SealError(f"{path} is not a record root wrote (root's, \"<uid> <gid> <mode>\"); "
                        f"check the owner and mode of {paths.logs} (deploy's, 0755 as install "
                        f"makes it), remove the record and run as root: {SEAL_FIX}")
    logs = open_dir_path(paths.logs)
    try:
        _give_back(logs, paths, int(fields[0]), int(fields[1]), int(fields[2], 8))
    finally:
        os.close(logs)


def read_unsupported(paths: BoxPaths) -> str | None:
    """The record's line ("<errno name> <filesystem>"), or None when there is
    none. A record root does not own, or one that is a link or not a plain
    file, is refused with SealError: a record that is not root's own would
    keep the log unsealed. Raises PermissionError for a caller who is not
    root (upgrade-root/ is root's alone): health reports that as needing root."""
    path = paths.audit_append_unsupported
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except PermissionError:
        raise
    except OSError as e:
        raise SealError(f"{e}. Then run as root: {SEAL_FIX}") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (st.st_uid, st.st_gid) != _root_owner():
            raise SealError(f"{path} is not root's (uid {st.st_uid}), so it does not show "
                            f"that this host cannot set the append-only attribute. Remove it "
                            f"and run as root: {SEAL_FIX}")
        data = f.read(RECORD_LIMIT_BYTES + 1)
    if len(data) > RECORD_LIMIT_BYTES:
        raise SealError(f"{path} is larger than {RECORD_LIMIT_BYTES} bytes; remove it and "
                        f"run as root: {SEAL_FIX}")
    return data.decode("utf-8", errors="replace").strip()


def _root_dir(paths: BoxPaths) -> None:
    """upgrade-root/, root's alone: created 0700 if missing, refused if it
    is a link or not root's."""
    try:
        os.mkdir(paths.upgrade_root, 0o700)
    except FileExistsError:
        pass
    except OSError as e:
        raise SealError(f"cannot create {paths.upgrade_root}: {e}") from e
    st = os.lstat(paths.upgrade_root)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != _root_owner()[0]:
        raise SealError(f"{paths.upgrade_root} is not a directory of root's own; refusing to "
                        f"keep root's audit records there", fix="re-run install.sh as root")


def _write_root_record(paths: BoxPaths, path: Path, text: str) -> None:
    """A root-owned record in upgrade-root/, written by rename."""
    _root_dir(paths)
    try:
        atomic_write_bytes(path, text.encode(), RECORD_MODE, owner=_root_owner())
    except OSError as e:
        raise SealError(f"cannot write {path}: {e}") from e


def _remove(path: Path) -> None:
    try:
        unlink_nofollow(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        raise SealError(f"cannot remove {path}: {e}") from e


def mark_rotating(paths: BoxPaths, archive: str) -> None:
    """Mark a rotation to *archive* in progress: while it switches to the
    new log, `health` warns instead of reporting the log missing."""
    _write_root_record(paths, paths.audit_rotating, f"{time.time():.0f} {archive}\n")


def unmark_rotating(paths: BoxPaths) -> None:
    _remove(paths.audit_rotating)


def rotation_in_progress(paths: BoxPaths) -> bool:
    """Whether a rotation's marker is there, root's and fresh. A stale one
    (a killed rotation) is ignored. Raises PermissionError when not root."""
    try:
        st = os.lstat(paths.audit_rotating)
    except FileNotFoundError:
        return False
    return (stat.S_ISREG(st.st_mode) and st.st_uid == _root_owner()[0]
            and time.time() - st.st_mtime < ROTATION_MARKER_FRESH_SECONDS)


def _take_lock(paths: BoxPaths, wait: float) -> int | None:
    """upgrade-root/audit.lock (root's alone), held exclusively, within
    *wait* seconds; None when another seal or rotation holds it that long."""
    try:
        fd = open_root_lock(paths, paths.audit_lock)
    except OSError as e:
        raise SealError(f"cannot open {paths.audit_lock}: {e}") from e
    deadline = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.2)


@contextmanager
def audit_locked(paths: BoxPaths) -> Iterator[None]:
    """The block runs alone among seals and rotations: one may close logs/
    (logs_closed), and another giving it back or closing it again meanwhile
    would undo that. Waits up to AUDIT_LOCK_WAIT_SECONDS. Raises SealError."""
    fd = _take_lock(paths, AUDIT_LOCK_WAIT_SECONDS)
    if fd is None:
        raise SealError(f"another audit log seal or rotation has held {paths.audit_lock} for "
                        f"over {AUDIT_LOCK_WAIT_SECONDS} seconds; nothing was changed",
                        fix="let it finish (sudo journalctl -u boxmunge-audit-rotate), then run "
                            "this again")
    try:
        yield
    finally:
        os.close(fd)   # releases the lock


def recover_left_closed(paths: BoxPaths) -> bool:
    """Give logs/ back when a seal or rotation was killed with it closed:
    only when no seal or rotation is running (the lock is free at once), so
    the record is a dead run's, never a live one's. Whether it did. Raises
    SealError."""
    fd = _take_lock(paths, 0)
    if fd is None:
        return False
    try:
        if not os.path.lexists(paths.audit_logs_closed):
            return False
        reopen_logs(paths)
        return True
    finally:
        os.close(fd)


def seal(paths: BoxPaths) -> list[str]:
    """As root: make logs/audit.jsonl deploy's and 0640 with the append-only
    attribute, creating it (logs_closed) if it is missing; one that is so
    already is left alone (own_and_seal). First give logs/ back if a killed
    run left it closed (reopen_logs). On a host that cannot set the
    attribute, record why (upgrade-root/audit-append-unsupported) and
    return; a later seal that sets it removes the record. Returns why each
    archive-named look-alike is none (scan_archives): they are left alone
    and never fail install (and with it every release, security ones
    included). Runs alone among seals and rotations (audit_locked). Raises
    SealError for anything else, the active log not being a plain regular
    file included."""
    with audit_locked(paths):
        reopen_logs(paths)
        return _seal(paths)


def _seal(paths: BoxPaths) -> list[str]:
    where = paths.audit_log
    try:
        fd = open_log(where)
    except FileNotFoundError:
        with logs_closed(paths) as logs:
            fd = create_in_logs(logs, where, os.O_RDONLY, 0o600)
            try:
                sealed = _seal_or_record(paths, fd, where)
            finally:
                os.close(fd)
    else:
        try:
            sealed = _seal_or_record(paths, fd, where)
        finally:
            os.close(fd)
    if not sealed:
        return []
    found = scan_archives(paths, attribute=True, today=datetime.now(timezone.utc).date())
    _remove(paths.audit_append_unsupported)
    return found.look_alikes


def _seal_or_record(paths: BoxPaths, fd: int, where: Path) -> bool:
    """own_and_seal the log; on a host that cannot set the attribute, make
    it deploy's and 0640 and record why. Whether it is sealed."""
    try:
        own_and_seal(fd, where, attribute=True)
        return True
    except AppendUnsupported as e:
        own_and_seal(fd, where, attribute=False)
        _write_root_record(paths, paths.audit_append_unsupported,
                           f"{e.errno_name} {e.filesystem}\n")
        return False
