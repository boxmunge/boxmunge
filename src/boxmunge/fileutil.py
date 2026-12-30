"""File utilities — atomic writes and project locking.

Lock order
----------
Root timers and deploy-user commands coordinate through advisory flocks,
each taken through lock_file: a shared lock file is reached without following
a link and held only while its name is the file locked.
To rule out deadlock, a process only ever acquires them in this order
(outermost first) and releases them in reverse:

1. ``upgrade-root/upgrade.lock``: one platform upgrade at a time (upgrade
   shim, ``auto-update``, ``check-probation``, and the supervisor's plugin
   and UI commands). Root's alone (lock_file.root_lock).
2. ``upgrade-root/container-update.lock``: one ``container-update`` run at
   a time. Root's alone (lock_file.open_root_lock), as only root runs it.
   ``state/.self-test.lock`` (``self_test_record.run_lock``) comes next: one
   self-test run at a time, root's or deploy's, held across the canary's own
   project lock. ``state/.rehearsal.lock`` (``recovery.evidence.run_lock``) is
   its like for rehearsals, held across ``state/jobs/gate.lock`` and, for a
   short part of the run, the project's lock. No process takes both.
3. ``state/<project>.lock`` (``project_lock``): every mutation of one
   project's compose, Caddy, or lifecycle state: deploy, stage, promote,
   unstage, rollback, restore, backup, pause, resume, recover,
   project-delete, container-update, CVE scan and quarantine lift, and the
   health tick. Non-blocking. A process holds **at most one** project lock
   and never acquires a second project lock while holding one (save the
   migration and the short plugin-admission exception, items 5–6).
4. Short blocking locks, always innermost: ``state/.registry.lock``
   (``registry_lock``), ``state/.caddy.lock`` (inside ``caddy_reload``),
   ``state/secrets-locks/*.lock`` (one per
   secrets file, around every write of it), and ``state/jobs/<id>.lock``
   (one per job, around each write or read of its record), and
   ``state/.self-test-record.lock`` (each write of the last result), and
   ``state/.kev-lists.lock`` (each change of the known-exploited lists and
   their withdrawals; waits at most 30 s). None of them is held while
   acquiring any other lock, and none is held across slow work.
5. The user-namespace migration (``boxmunge-server userns migrate|rollback``,
   root, run by the upgrade shim under ``upgrade.lock``) holds every project
   lock at once, taken in name order. Plugin installation also holds the
   upgrade lock, so those multi-project operations cannot overlap. It never
   holds the Caddy lock across its work (that lock is not re-entrant and caddy_reload
   takes it).
6. Plugin install holds ``upgrade.lock``, ``config/plugins.lock`` and its
   own plugin project lock, then briefly takes registered ``boxmunge*``
   project locks in sorted order. Plugin names cannot use that namespace,
   so its own lock is disjoint. It rechecks aliases and publishes the pending
   plugin name before releasing the namespace locks; DNS, provisioning and
   activation stay outside that short section. A busy lock refuses the
   install for retry. Ordinary project operations hold only their own lock
   and never acquire plugins.lock, so they cannot form the opposite order.

7. Root plugin support switches and removal take ``config/plugins.lock``
   before ``config/ui-state/ui-walls.lock``, then the passkeys lock. Apid
   status screen operations take only the latter two, in that order, and
   re-read the active grant under the screen lock. Ceremony locks are never
   held while acquiring the screen lock.
8. ``config/ui-state/plugin-access.lock`` (``access.store.consent_lock``)
   covers the access file and its tombstones. Root's alone, not re-entrant,
   and innermost: it is taken inside ``upgrade.lock``, ``plugins.lock`` or a
   project lock, and no other lock but the audit log's own is acquired while holding it.

Gating checks (paused, quarantined, monitor-stopped) that decide whether a
project may be mutated are made *after* taking the project lock, so a
concurrent quarantine cannot land between the check and the action.

One lock owner: every operate command is split into an entry point
(``run_*``) that prompts, takes the project lock and does nothing else, and
a core (``*_locked``) that assumes the lock is held, never acquires it, and
rechecks eligibility (lifecycle blocks, staging state) itself immediately
before mutating. Cores call other cores, never another entry point, so a
composed operation (promote = deploy + unstage) holds one lock throughout.
Network calls that do not need the lock (webhooks, Pushover) run after it
is released.
"""

import errno
import fcntl
import os
import stat
from contextlib import contextmanager
from pathlib import Path
import time
from typing import TYPE_CHECKING, Callable, Iterator

from boxmunge.lock_holder import lock_holder
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import fchown_deploy, open_dir_path, parent_and_name
from boxmunge.fs_tree import (
    beneath, lstat_beneath, open_dir_beneath_nofollow, rmtree_beneath,
)
from boxmunge.lock_file import LockFile

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def fsync_dir(path: Path) -> None:
    """fsync a directory, making the names created or renamed in it durable.

    A rename() or link() is atomic but not durable: until the directory is
    synced, a power loss can bring back the old name or lose the new one.
    The directory is reached by open_dir_path (no planted link followed).
    """
    fd = open_dir_path(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class RenamedNotSyncedError(OSError):
    """durable_rename renamed the file, but syncing its directory failed:
    path already holds the new content, though a crash may bring back the old."""


def durable_rename(tmp_path: Path, path: Path) -> None:
    """Rename a fully written temp file over path, durably.

    The temp file must be in path's directory, which is opened once (by
    open_dir_path) and used for every step. Its data is synced before
    the rename and the directory after it, so after a crash path holds
    either the old content or the complete new content, never an empty or
    partial file, and never the old content once this has returned.
    Raises RenamedNotSyncedError (an OSError) when only the directory sync
    failed, so a caller can tell a done rename from a failed one.
    """
    if os.path.abspath(tmp_path.parent) != os.path.abspath(path.parent):
        raise ValueError(f"{tmp_path} is not in {path.parent}")
    with beneath(path) as (dir_fd, name):
        fd = open_regular_nofollow(Path(tmp_path.name), os.O_RDONLY, dir_fd=dir_fd)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp_path.name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        try:
            os.fsync(dir_fd)
        except OSError as e:
            raise RenamedNotSyncedError(
                e.errno, f"{tmp_path.name} was renamed to {path}, but {path.parent} was not "
                f"synced: {e.strerror or e}") from e


def durable_link(src: Path, dest: Path) -> None:
    """link() src to dest, then sync dest's directory, so the new name
    survives a crash once this returns. Raises FileExistsError when dest
    exists: a link never replaces anything. src's data must already be
    synced (the link adds a name, not content). Both directories are
    reached by open_dir_path, and a link at src is linked, not followed."""
    with beneath(src) as (src_fd, src_name), beneath(dest) as (dest_fd, dest_name):
        os.link(src_name, dest_name, src_dir_fd=src_fd, dst_dir_fd=dest_fd,
                follow_symlinks=False)
        os.fsync(dest_fd)


def durable_unlink(path: Path) -> None:
    """unlink() path, then sync its directory, so the name cannot come back
    after a crash once this returns. The directory is reached by open_dir_path."""
    with beneath(path) as (dir_fd, name):
        os.unlink(name, dir_fd=dir_fd)
        os.fsync(dir_fd)


class LinkedTargetError(OSError):
    """The destination of a write that refuses links is a symlink."""


def atomic_write_text(
    path: Path, content: str, mode: int | None = None, *, refuse_link: bool = False,
) -> None:
    """Write UTF-8 text to path atomically and durably (see atomic_write_bytes)."""
    atomic_write_bytes(path, content.encode("utf-8"), mode, refuse_link=refuse_link)


def atomic_write_bytes(
    path: Path, content: bytes, mode: int | None = None,
    owner: tuple[int, int] | None = None, *, refuse_link: bool = False,
) -> None:
    """Write bytes to path atomically and durably via temp file + rename.

    Creates parent directories if needed (as mkdir_p_deploy does). The
    directory is opened once, by fs_walk.open_dir_path, so a link
    swapped in for any directory on the way (state/health, say) is refused
    rather than followed, and the temp, its rename and the sync all happen
    relative to that descriptor. Mode and ownership (``owner``, or deploy
    when running as root) are set on the temp file's descriptor, so the
    final file is never visible with the wrong permissions. The file's data
    is synced before the rename and the directory after it, as
    durable_rename does; a failure of that last sync alone raises
    RenamedNotSyncedError.

    With ``refuse_link``, a symlink at path raises LinkedTargetError instead
    of being replaced. It is checked after the temp is written, right before
    the rename; rename(2) cannot refuse a symlink itself, so a link created in
    the instant between the two is still replaced. Only a writer of path's
    directory can do that, and it could replace the file anyway.
    """
    dir_fd, name = open_dir_path(path.parent, create=True), path.name
    tmp = f".{path.stem}.{os.urandom(6).hex()}.tmp"
    try:
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dir_fd)
        except OSError as e:
            raise OSError(e.errno, e.strerror, str(path.parent / tmp)) from e
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(content)
                f.flush()
                if mode is not None:
                    os.fchmod(f.fileno(), mode)
                if owner is not None:
                    os.fchown(f.fileno(), *owner)
                else:
                    fchown_deploy(f.fileno(), str(path.parent / tmp))
                os.fsync(f.fileno())
                _check_still_named(tmp, dir_fd, os.fstat(f.fileno()), path)
            if refuse_link and _is_link(name, dir_fd):
                raise LinkedTargetError(f"{path} is a symlink; refusing to replace it")
            os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
        try:
            os.fsync(dir_fd)
        except OSError as e:
            raise RenamedNotSyncedError(
                e.errno, f"{tmp} was renamed to {path}, but {path.parent} was not "
                f"synced: {e.strerror or e}") from e
    finally:
        os.close(dir_fd)


def _check_still_named(tmp: str, dir_fd: int, written: os.stat_result, path: Path) -> None:
    """The temp's name is still the file written: one swapped (for a link to
    another file, say) by a writer of the directory would be renamed into
    place instead. Raises OSError."""
    try:
        named = os.stat(tmp, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        named = None
    if named is None or (named.st_dev, named.st_ino) != (written.st_dev, written.st_ino):
        raise OSError(errno.ESTALE, f"the temp file for {path} was replaced or removed while "
                      f"it was written, so {path} was not written. Something else writes "
                      f"in {path.parent}: find what, then run the command again")


def _is_link(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except FileNotFoundError:
        return False


DISCARDED = ".discarded"


def _sync_tree_beneath(top: int, label: str) -> None:
    """fsync every regular file and directory under the open directory
    ``top`` (itself included), through directory descriptors only."""
    for root, _dirs, files, dirfd in os.fwalk(".", dir_fd=top, follow_symlinks=False):
        for name in files:
            st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if stat.S_ISREG(st.st_mode):
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                 | os.O_CLOEXEC, dir_fd=dirfd)
                except OSError as e:
                    raise OSError(e.errno, f"cannot sync {os.path.join(label, root, name)}: "
                                  f"{e.strerror}") from e
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        os.fsync(dirfd)


def sync_tree(path: Path) -> None:
    """fsync every regular file and directory under ``path`` (itself
    included) without following links, so a directory renamed into place
    afterwards cannot come back from a power loss holding empty files."""
    with beneath(path) as (dir_fd, name):
        _sync_entry(dir_fd, name, path)


def _sync_entry(dir_fd: int, name: str, path: Path) -> None:
    st = lstat_beneath(dir_fd, name)
    if st is None:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    if stat.S_ISLNK(st.st_mode):
        raise OSError(f"{path} is a symlink; refusing to sync through it")
    if stat.S_ISDIR(st.st_mode):
        top = open_dir_beneath_nofollow(dir_fd, name, path)
        try:
            _sync_tree_beneath(top, str(path))
        finally:
            os.close(top)
    elif stat.S_ISREG(st.st_mode):
        fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=dir_fd,
                                   links=st.st_nlink)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def sync_entries(entries: list[Path], parent: Path) -> None:
    """fsync the given entries of ``parent`` (trees whole, links not
    followed) and then ``parent`` itself, which holds their names."""
    dir_fd = open_dir_path(parent)
    try:
        for entry in entries:
            if os.path.abspath(entry.parent) != os.path.abspath(parent):
                raise ValueError(f"{entry} is not in {parent}")
            st = lstat_beneath(dir_fd, entry.name)
            if st is not None and not stat.S_ISLNK(st.st_mode):
                _sync_entry(dir_fd, entry.name, entry)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def durable_rename_dir(src: Path, dest: Path) -> None:
    """Rename a directory to a name that must not exist, durably. Both
    directories are reached by open_dir_path; a link at src is refused."""
    with beneath(src) as (src_fd, src_name), beneath(dest) as (dest_fd, dest_name):
        st = lstat_beneath(src_fd, src_name)
        if st is None or not stat.S_ISDIR(st.st_mode):
            raise OSError(errno.ENOTDIR, f"{src} is not a directory; refusing to move it")
        if lstat_beneath(dest_fd, dest_name) is not None:
            raise FileExistsError(f"{dest} already exists; refusing to replace it")
        os.rename(src_name, dest_name, src_dir_fd=src_fd, dst_dir_fd=dest_fd)
        os.fsync(dest_fd)
        os.fsync(src_fd)


def discard_dir(path: Path) -> None:
    """Remove a directory so that a crash never leaves it half-deleted under
    its own name: renamed to ``<name>.discarded`` first, then removed. A
    name already ending in ``.discarded`` (debris) is removed directly.
    Never follows a link: the parent is reached by open_dir_path, and the
    rename and removal (fs_tree.rmtree_beneath) act beneath it."""
    try:
        dir_fd, name = parent_and_name(path)
    except FileNotFoundError:
        return
    try:
        st = lstat_beneath(dir_fd, name)
        if st is None:
            return
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"{path} is not a directory; refusing to discard it")
        if not name.endswith(DISCARDED):
            doomed = name + DISCARDED
            if lstat_beneath(dir_fd, doomed) is not None:
                rmtree_beneath(dir_fd, doomed, path.with_name(doomed))
            os.rename(name, doomed, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.fsync(dir_fd)
            name = doomed
        rmtree_beneath(dir_fd, name, path.with_name(name))
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def sweep_discarded(directory: Path) -> None:
    """Remove the ``*.discarded`` debris a crash inside discard_dir left in
    ``directory``. Run by the cores that own it, under the project lock."""
    if not directory.is_dir():
        return
    for doomed in sorted(directory.glob(f"*{DISCARDED}")):
        discard_dir(doomed)


class LockError(Exception):
    """Raised when a project lock cannot be acquired."""


@contextmanager
def project_lock(project_name: str, paths: "BoxPaths") -> Iterator[None]:
    """Acquire an exclusive per-project lock. Non-blocking.

    Raises LockError if another operation holds the lock.
    Lock files are left on disk after release (advisory flock).
    """
    with LockFile(paths.project_lock_file(project_name)) as lock:
        if not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            raise LockError(
                f"Another operation is in progress for '{project_name}'. "
                f"Try again shortly."
            )
        yield


LOCK_POLL_SECONDS = 1


class LockWaitTimeout(LockError):
    """The project lock stayed held for the whole bounded wait."""

    def __init__(self, project: str, waited_seconds: float, holder: str | None) -> None:
        self.project = project
        self.waited_seconds = waited_seconds
        self.holder = holder
        who = holder or "an unknown process"
        super().__init__(
            f"'{project}' stayed locked for {waited_seconds:.0f}s, held by {who}."
        )


@contextmanager
def project_lock_wait(
    project: str, paths: "BoxPaths", *, timeout: float,
    on_wait: Callable[[str | None], None],
) -> Iterator[None]:
    """Like project_lock, but poll for up to ``timeout`` seconds.

    ``on_wait(holder)`` is called once, on the first refusal, with the
    holder's description (or None). Raises LockWaitTimeout when the wait
    runs out.
    """
    lock_path = paths.project_lock_file(project)
    start = time.monotonic()
    announced = False
    with LockFile(lock_path) as lock:
        while not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            holder = lock_holder(lock_path)
            if not announced:
                announced = True
                on_wait(holder)
            waited = time.monotonic() - start
            if waited >= timeout:
                raise LockWaitTimeout(project, waited, holder)
            time.sleep(LOCK_POLL_SECONDS)
        yield


@contextmanager
def registry_lock(paths: "BoxPaths") -> Iterator[None]:
    """Acquire an exclusive registry-wide lock. Blocking.

    Used to serialise load -> mutate -> save sequences against the project
    registry (state/projects.txt) so concurrent add/remove calls cannot lose
    each other's writes. Scope is registry-wide rather than per-project: the
    operation we're protecting is "rewrite the whole projects.txt", which
    sees every name.

    Blocks (LOCK_EX without LOCK_NB) — the protected critical section is a
    tiny file rewrite, so contention should resolve in milliseconds. We
    deliberately do not raise LockError here: callers are
    add_project / remove_project, which the operator expects to succeed
    rather than fail with "try again".
    """
    with exclusive_lock(paths.state / ".registry.lock"):
        yield


@contextmanager
def exclusive_lock(lock_path: Path, on_wait: Callable[[], None] | None = None) -> Iterator[None]:
    """Hold an exclusive flock on lock_path for the block. Blocking.

    For short critical sections only (a small file's read-modify-write),
    so waiting is preferable to failing with "try again". `on_wait` is
    called once, before blocking, only when the lock is already held.
    A shared lock file, which deploy may also take: a root-only lock (one in
    upgrade-root/) is refused, and is taken with lock_file.root_lock.
    """
    with LockFile(lock_path) as lock:
        if on_wait is None or not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            if on_wait is not None:
                on_wait()
            lock.acquire(fcntl.LOCK_EX)
        yield


@contextmanager
def shared_lock(lock_path: Path) -> Iterator[None]:
    """Hold a shared flock on lock_path for the block. Blocking. Readers
    take it beside writers' exclusive_lock: they wait out a write, never
    each other."""
    with LockFile(lock_path) as lock:
        lock.acquire(fcntl.LOCK_SH)
        yield
