# SPDX-License-Identifier: Apache-2.0
"""The access file and its tombstones on disk. Root writes them; others read.

Reading: `load_view`. Changing: `change`, one locked transaction. It appends and
syncs the tombstones first and writes the access file after. A refused append
changes nothing. A stop between the two leaves the tombstones ahead, which
revokes at once, and the next change takes the revoked rows out.

`access_marker` says that the access file holds this box's plugin access. Without
it the version 1 files do, and only the migration may write the access file.
"""
from __future__ import annotations

import fcntl
import os
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from types import MappingProxyType

from boxmunge import fs_walk, plugin_policy
from boxmunge.access import edit
from boxmunge.access.ids import AccessFileError, IdKind, format_time, is_service_id, mint
from boxmunge.access.schema import ACCESS_MAX_BYTES, AccessFile, OwnerPrincipal, parse_access, render_access
from boxmunge.access.tombstones import GENESIS, TOMBSTONES_MAX_BYTES, Ledger, Tombstone, read_ledger
from boxmunge.access.view import AccessView
from boxmunge.crashpoint import crash_point
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.lock_file import LockFile

# Every plugin's API process checks its own grants, under a user id of its own
# and with no groups. So anyone may pass through the directory, though not list
# it, and may read the tombstones. Only root writes. Other files kept there are
# PRIVATE_MODE or tighter.
DIRECTORY_MODE = 0o751
TOMBSTONES_MODE = 0o644
PRIVATE_MODE = 0o640
V1_FILES = ("plugin-access.yml", "plugin-root-flags.yml")
MIGRATE_COMMAND = "sudo boxmunge-server upgrade --apply"
VERIFY_COMMAND = "sudo boxmunge-server access verify"


def now() -> datetime:
    return datetime.now(timezone.utc)


def file_owner() -> tuple[int, int]:
    """root:deploy, or root's own group on a box without a deploy user yet."""
    deploy = fs_walk.deploy_ids() if fs_walk.running_as_root() else None
    return plugin_policy.OWNER, deploy[1] if deploy else plugin_policy.GROUP


@contextmanager
def consent_lock(paths, name="plugin-access.lock", *, timeout: float | None = None):
    """Use the same private directory and flock pattern as box appearance.
    With *timeout*, raise TimeoutError after that many seconds."""
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError("Plugin access changes need root. Run sudo boxmunge-server plugin access.")
    parent = plugin_policy._open_config(paths)
    try:
        try:
            os.mkdir("ui-state", mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        private = fs_walk.descend(parent, ["ui-state"], paths.config)
        try:
            st = os.fstat(private)
            if st.st_uid != plugin_policy.OWNER or stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError("Plugin access locks need a root-owned config/ui-state directory with mode 0700.")
        finally:
            os.close(private)
    finally:
        os.close(parent)

    def setup(fd, _):
        if os.fstat(fd).st_uid != plugin_policy.OWNER:
            raise ValueError("Plugin access lock must be root-owned.")
        os.fchmod(fd, 0o600)

    file = paths.config / "ui-state" / name
    with LockFile(file, create_dir=False, setup=setup) as held:
        if timeout is None:
            held.acquire(fcntl.LOCK_EX)
        else:
            until = time.monotonic() + timeout
            while not held.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
                if time.monotonic() >= until:
                    raise TimeoutError(f"{file} was held by another change for {timeout:g} seconds.")
                time.sleep(0.1)
        yield


# --- reading ----------------------------------------------------------------

def _root_only(fd: int, path, owner: int | None) -> None:
    st = os.fstat(fd)
    if st.st_uid != (plugin_policy.OWNER if owner is None else owner) or st.st_mode & 0o022:
        raise AccessFileError(f"{path} must belong to root, without group or other write permission.")


def _read(directory: int, path, limit: int, owner: int | None) -> bytes:
    fd = open_regular_nofollow(path.relative_to(path.parent), os.O_RDONLY, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        _root_only(stream.fileno(), path, owner)
        return stream.read(limit + 1)


def _open_state(paths, owner: int | None = None, *, search_only: bool = True) -> int:
    """The directory of the tombstones. Reading needs only permission to pass
    through it, which is all a plugin's process has; *search_only* off also lets it be synced."""
    above = fs_walk.open_dir_path(paths.access_state.parent)
    try:
        fd = os.open(paths.access_state.name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
                     | (getattr(os, "O_PATH", 0) if search_only else 0), dir_fd=above)
    finally:
        os.close(above)
    try:
        _root_only(fd, paths.access_state, owner)
    except BaseException:
        os.close(fd)
        raise
    return fd


def input_paths(paths) -> list:
    """Every path load_view opens, for a cache that must notice a change."""
    return [paths.root, paths.config, paths.access_file, paths.access_state, paths.access_tombstones]


def read_access(paths, *, owner: int | None = None) -> AccessFile:
    """The access file. FileNotFoundError when there is none; AccessFileError when it cannot be used."""
    try:
        directory = plugin_policy._open_config(paths, owner=owner)
        try:
            data = _read(directory, paths.access_file, ACCESS_MAX_BYTES, owner)
        finally:
            os.close(directory)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{paths.access_file} does not exist. {absent_remedy(paths)}") from exc
    except (OSError, ValueError) as exc:
        raise AccessFileError(f"{paths.access_file} cannot be used: {exc}") from exc
    try:
        return parse_access(data)
    except AccessFileError as exc:
        raise AccessFileError(f"{exc} Correct {paths.access_file} as root, then check it from the supervisor "
                              f"account with: {VERIFY_COMMAND}") from exc


def read_tombstones(paths, *, owner: int | None = None) -> bytes | None:
    """The tombstone file's bytes, or None when there is none."""
    try:
        directory = _open_state(paths, owner)
        try:
            return _read(directory, paths.access_tombstones, TOMBSTONES_MAX_BYTES, owner)
        finally:
            os.close(directory)
    except FileNotFoundError:
        return None


def ledger_for(paths, head: str, *, owner: int | None = None) -> Ledger:
    try:
        return read_ledger(read_tombstones(paths, owner=owner), head)
    except (OSError, ValueError) as exc:
        return read_ledger(None, head, unreadable=str(exc))


def load_view(paths, *, owner: int | None = None) -> AccessView:
    """What is in force now, read from the files. Any exception means no access.

    FileNotFoundError when there is no access file; AccessFileError when it
    cannot be used. A fault in the tombstones is in the view's ledger instead,
    because the owner's keys go on working behind one.
    """
    for _ in range(3):
        # The access file first: its head is then never newer than the tombstones.
        access = read_access(paths, owner=owner)
        ledger = ledger_for(paths, access.head, owner=owner)
        if ledger.fault is None:
            break
        time.sleep(0.02)                       # an append or a repair may have been halfway
    return AccessView(access, ledger)


# --- what the box is on -----------------------------------------------------

def v1_files(paths) -> list:
    return [path for path in (paths.config / name for name in V1_FILES) if os.path.lexists(path)]


def migrated(paths) -> bool:
    """Whether the access file, and not the version 1 files, holds the plugin access."""
    try:
        directory = _open_state(paths)
    except FileNotFoundError:
        return False
    try:
        _read(directory, paths.access_marker, 4096, None)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(directory)


def absent_remedy(paths) -> str:
    try:
        lost = migrated(paths)
    except (OSError, ValueError) as exc:
        return f"{paths.access_marker} cannot be read: {exc}"
    if lost:
        return (f"Put back a copy of it. To start again without any plugin grant or project key instead, remove "
                f"{paths.access_marker} and run: {MIGRATE_COMMAND}")
    return f"Create it with: {MIGRATE_COMMAND}"


def write_marker(paths, text: str) -> None:
    ensure_state_directory(paths)
    atomic_write_bytes(paths.access_marker, text.encode(), mode=TOMBSTONES_MODE, owner=file_owner(), refuse_link=True)


def drop_v1_files(paths) -> None:
    """The consent file first: beside the marker, it alone says that the old files are in use."""
    for path in v1_files(paths):
        unlink_nofollow(path, missing_ok=True)
        crash_point(f"access-v1-dropped-{path.name}")


# --- writing ----------------------------------------------------------------

def ensure_state_directory(paths) -> None:
    ensure_root_directory(paths.access_state, DIRECTORY_MODE, file_owner())


def ensure_root_directory(directory, final_mode: int, final_owner: tuple[int, int]) -> None:
    """Make a directory of root's, and the one above it, if missing."""
    above = directory.parent
    fd = fs_walk.open_dir_path(above.parent)
    try:
        for path, mode, owner in ((above, 0o755, (plugin_policy.OWNER, plugin_policy.GROUP)),
                                  (directory, final_mode, final_owner)):
            try:
                os.mkdir(path.name, mode=0o700, dir_fd=fd)
                made = True
            except FileExistsError:
                made = False
            child = fs_walk.descend(fd, [path.name], path.parent)
            if made:
                os.fchown(child, *owner)
                os.fchmod(child, mode)
                os.fsync(fd)
            os.close(fd)
            fd = child
        _root_only(fd, directory, None)
    finally:
        os.close(fd)


def append_tombstones(paths, ledger: Ledger, new: tuple[Tombstone, ...]) -> None:
    """Add *new* after the entries of *ledger*, and sync. All of them or none."""
    ensure_state_directory(paths)
    before = sum(len(entry.line) for entry in ledger.entries)
    data = b"".join(entry.line for entry in new)
    directory = _open_state(paths, search_only=False)
    try:
        fd = open_regular_nofollow(paths.access_tombstones.relative_to(paths.access_state),
                                   os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600, dir_fd=directory)
        try:
            if os.fstat(fd).st_size == 0:
                os.fchown(fd, *file_owner())
                os.fchmod(fd, TOMBSTONES_MODE)
            _root_only(fd, paths.access_tombstones, None)
            if os.fstat(fd).st_size != before:
                raise AccessFileError(f"Nothing was revoked. {paths.access_tombstones} changed while it was in use.")
            try:
                _write_all(fd, data)
                os.fsync(fd)
                os.fsync(directory)
            except OSError as exc:
                os.ftruncate(fd, before)
                os.fsync(fd)
                raise AccessFileError(f"Nothing was revoked: {paths.access_tombstones} cannot be written ({exc}). "
                                      "Free some space or correct the disk, then try again.") from exc
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]


def write_access(paths, access: AccessFile) -> None:
    """Replace the access file. For `change`, the migration and the repair only."""
    atomic_write_bytes(paths.access_file, render_access(access), mode=0o644, owner=file_owner(), refuse_link=True)


def new_access(ledger: Ledger) -> AccessFile:
    """An access file with the owner and nothing else, after whatever *ledger* already revoked."""
    if ledger.fault:
        raise AccessFileError(ledger.fault)
    owner = mint(IdKind.PRINCIPAL)
    empty = MappingProxyType({})
    return AccessFile(owner, empty, MappingProxyType({owner: OwnerPrincipal("owner", format_time(now()))}),
                      empty, (), empty, (), ledger.head)


@dataclass
class Change:
    """The access file inside one transaction. Set `access` to what an `edit.add_*`
    returned; revoke through `revoke`, which keeps the tombstones in order."""
    access: AccessFile
    ledger: Ledger
    now: datetime
    tombstones: list[Tombstone] = field(default_factory=list)

    @property
    def view(self) -> AccessView:
        return AccessView(self.access, self.ledger)

    def revoke(self, function, id: str, *, reason: str, by: str | None = None, **options) -> None:
        """*function* is one of `edit.revoke_*`; *by* is the owner unless given."""
        self.access, new = function(self.access, self.ledger, id, by=by or self.access.owner, reason=reason,
                                    now=self.now, **options)
        self.ledger = replace(self.ledger, entries=(*self.ledger.entries, *new))
        self.tombstones += new

    def finish_interrupted(self) -> None:
        """Take out the rows an earlier, interrupted change had already revoked."""
        for entry in self.ledger.entries:
            section, function = _REVOKE.get(entry.kind, (None, None))
            if section is None or not _holds(self.access, section, entry.id):
                continue
            by = entry.by if entry.by in self.access.principals or is_service_id(entry.by) else None
            options = {"supervisor_allows_no_owner_key": True} if entry.kind == "credential" else {}
            self.revoke(function, entry.id, reason=entry.reason, by=by, **options)


_REVOKE = {"project": ("projects", edit.revoke_project), "principal": ("principals", edit.revoke_principal),
           "credential": ("credentials", edit.revoke_credential), "grant": ("grants", edit.revoke_grant)}


def _holds(access: AccessFile, section: str, id: str) -> bool:
    rows = getattr(access, section)
    live = ({row.id for row in rows.values()} if section == "projects" else
            {row.id for row in rows} if section == "grants" else set(rows))
    return id in live or any((row.raw.get("id") if section in ("projects", "grants") else row.key) == id
                             for row in access.inert_in(section))


def change(paths, mutate) -> AccessView:
    """Run *mutate* on a Change under the lock and store the result: all of it or none.

    On a box with no access file and nothing to migrate it makes a new one.
    """
    with consent_lock(paths):
        existing = None
        moved = migrated(paths)
        # A consent file beside the marker is newer than the access file, or the move is not finished.
        if moved and not os.path.lexists(paths.config / V1_FILES[0]):
            existing = read_access(paths)
        elif moved or os.path.lexists(paths.access_file) or v1_files(paths):
            raise AccessFileError(f"This box's plugin access is not, or not fully, in {paths.access_file} yet. "
                                  f"Nothing was changed. Run: {MIGRATE_COMMAND}")
        view = apply(paths, existing, mutate)
        if existing is None:
            write_marker(paths, "created\n")
        drop_v1_files(paths)
        return view


def apply(paths, existing: AccessFile | None, mutate) -> AccessView:
    """One transaction for a caller that holds the lock: *existing* is what is
    on disk, or None to start a new file."""
    ledger = ledger_for(paths, existing.head if existing else GENESIS)
    if ledger.fault:
        raise AccessFileError(f"Nothing was changed. {ledger.fault}")
    work = Change(existing or new_access(ledger), ledger, now())
    work.finish_interrupted()
    mutate(work)
    result = replace(work.access, head=work.ledger.head)
    render_access(result)                      # refuse what cannot be written before anything is revoked
    if work.tombstones:
        append_tombstones(paths, ledger, tuple(work.tombstones))
        crash_point("access-tombstones-appended")
    if existing is None or result != existing:
        write_access(paths, result)
    return AccessView(result, replace(work.ledger, pending=0))


def problem(paths) -> str:
    """What is wrong with the files, or an empty string."""
    try:
        view = load_view(paths)
    except (OSError, ValueError) as exc:
        return str(exc)
    return view.ledger.fault or ""

