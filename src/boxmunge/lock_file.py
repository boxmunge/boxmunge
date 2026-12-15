# SPDX-License-Identifier: Apache-2.0
"""Lock files, reached without following a link and held by inode and name.

`flock` locks an inode, not a name. A lock file in a directory deploy can
write (state/ and below) can be unlinked or replaced by deploy between a
process's open and its flock, so a second process opening the name locks a
different inode and both proceed. Two kinds of lock live here:

- Shared locks (`LockFile`), taken by root and by the deploy user. The
  directory is opened by fs_walk.open_dir_path (no link deploy planted
  on the way is followed), the file beneath it without following a link,
  and after every flock the name must still be the file locked; if not, the
  file is opened again and locked again, a few times, then the take fails
  loudly. Deploy can still unlink a lock while it is held: it takes part in
  these locks anyway, and nothing root does is safe only because of one.
- Root-only locks (`open_root_lock`), for operations only root runs. They
  live in upgrade-root/, root's alone (0700, in root's /opt/boxmunge), so
  no other user can remove or replace them at all. The directory is
  refused, naming the fix, unless it is this user's and closed to others.
  Each is made 0600 and its owner's alone, never handed to deploy: the
  upgrade shim and every root opener refuse one that is not root's. A
  caller who is not root cannot reach the directory, so it never makes one.
  `LockFile` refuses a name there: it would hand the file to deploy.
"""
from __future__ import annotations

import errno
import fcntl
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import fchown_deploy, open_dir_path

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

# How many times a lock whose name was swapped after the flock is taken
# again before the take fails. Each swap needs another process to replace
# the file in that instant: past a few, something is doing it on purpose.
SWAP_RETRIES = 3

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class LockSwappedError(OSError):
    """A shared lock file was replaced or removed each time it was taken."""


class RootLockDirError(OSError):
    """upgrade-root/ is not this user's alone, so it cannot hold root-only locks."""


# The directory every root-only lock lives in (BoxPaths.upgrade_root's name).
ROOT_LOCK_DIR = "upgrade-root"


def root_only(path: Path) -> bool:
    """Is ``path`` a root-only lock (one in upgrade-root/)?"""
    return path.parent.name == ROOT_LOCK_DIR


def give_back_to_root(path: Path) -> str:
    """The supervisor's command that makes a root-only lock root's again."""
    return f"sudo chown root:root {path} && sudo chmod 0600 {path}"


def share_with_deploy(fd: int, path: Path) -> None:
    """Mode 0660, group deploy: root and the deploy group can take the flock,
    nobody else (flock needs only a read-only descriptor, so a
    world-readable lock file would let any local user stall boxmunge)."""
    try:
        os.fchmod(fd, 0o660)
    except OSError:
        pass  # not the owner: root, which owns it, set it up
    fchown_deploy(fd, str(path))


class LockFile:
    """An open shared lock file. Use `acquire`, then `close` (or `with`)."""

    def __init__(self, path: Path, *, create_dir: bool = True,
                 setup: Callable[[int, Path], None] = share_with_deploy) -> None:
        if root_only(path):
            raise ValueError(f"{path} is a root-only lock; take it with lock_file.root_lock, "
                             f"which keeps it root's 0600. A shared lock file is handed to "
                             f"deploy, and the upgrade shim and every root opener then refuse it")
        self.path = path
        self._setup = setup
        self._name = path.name
        self._dir = open_dir_path(path.parent, create=create_dir)
        try:
            self.fd = self._open()
        except BaseException:
            os.close(self._dir)
            raise

    def _open(self) -> int:
        fd = open_regular_nofollow(Path(self._name), os.O_CREAT | os.O_RDWR, 0o660,
                                   dir_fd=self._dir)
        try:
            self._setup(fd, self.path)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _named(self) -> bool:
        """Is the name still the file this descriptor holds?"""
        held = os.fstat(self.fd)
        try:
            named = os.stat(self._name, dir_fd=self._dir, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino)

    def acquire(self, op: int) -> bool:
        """flock(op). False when `op` has LOCK_NB and the lock is held. Raises
        LockSwappedError when the name was swapped after each of
        SWAP_RETRIES flocks (another process locking the name would lock
        another inode, so holding this one would exclude nobody)."""
        for _ in range(SWAP_RETRIES):
            try:
                fcntl.flock(self.fd, op)
            except BlockingIOError:
                return False
            if self._named():
                return True
            os.close(self.fd)   # drops the flock on the orphaned inode
            self.fd = -1        # closed: never closed (or unlocked) again
            self.fd = self._open()
        raise LockSwappedError(
            errno.ESTALE, f"{self.path} was replaced or removed each of the {SWAP_RETRIES} "
            f"times it was locked, so it was not taken. Something other than boxmunge is "
            f"changing it: find what (it is in a directory the deploy user can write), "
            f"then run the command again")

    def close(self) -> None:
        """Unlock (a forked child may share the descriptor) and close. A
        descriptor a failed reopen left unset is skipped; the directory's is
        closed whatever happens."""
        try:
            if self.fd >= 0:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
                os.close(self.fd)
                self.fd = -1
        finally:
            os.close(self._dir)

    def __enter__(self) -> LockFile:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def open_root_lock_dir(where: Path) -> int:
    """upgrade-root/, made 0700 if missing, refused unless this user's and
    closed to every other user. A caller who is not root cannot open (or
    make) root's, and is told to run as the supervisor."""
    parent = open_dir_path(where.parent)
    try:
        try:
            os.mkdir(where.name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        fd = os.open(where.name, _DIR_FLAGS, dir_fd=parent)
    except PermissionError as e:
        raise RootLockDirError(e.errno, f"{where} is root's alone ({e.strerror}), so its "
                               f"locks are taken only as root; nothing was made there. Run "
                               f"the command as the supervisor, with sudo") from e
    except OSError as e:
        raise RootLockDirError(e.errno, f"{where} cannot be opened as a directory "
                               f"({e.strerror}); refusing to keep root-only locks there. "
                               f"Remove it if it is a link, then run the command "
                               f"again") from e
    finally:
        os.close(parent)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise RootLockDirError(
            errno.EPERM, f"{where} is owned by uid {st.st_uid} with mode "
            f"{oct(st.st_mode & 0o7777)}, so it is not root's alone; refusing to keep "
            f"root-only locks there. Fix it as the supervisor: sudo chown root:root {where} "
            f"&& sudo chmod 0700 {where}")
    return fd


def open_root_lock(paths: BoxPaths, lock_path: Path) -> int:
    """Open (making it if missing) a root-only lock file in upgrade-root/.
    Nobody but its owner can change that directory, so the name cannot be
    swapped under a flock. Raises RootLockDirError, or OSError for anything
    but a plain file of this user's at the name."""
    if lock_path.parent != paths.upgrade_root:
        raise ValueError(f"{lock_path} is not in {paths.upgrade_root}")
    dir_fd = open_root_lock_dir(lock_path.parent)
    try:
        fd = open_regular_nofollow(Path(lock_path.name), os.O_CREAT | os.O_RDWR, 0o600,
                                   dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    owner = os.fstat(fd).st_uid
    if owner != os.geteuid():
        os.close(fd)
        raise RootLockDirError(errno.EPERM, f"{lock_path} is owned by uid {owner}, not "
                               f"{os.geteuid()}; refusing to lock it. Give it back to root "
                               f"as the supervisor, then run the command again: "
                               f"{give_back_to_root(lock_path)}")
    return fd


class LockBusy(Exception):
    """A root-only lock stayed held for the whole bounded wait."""


@contextmanager
def root_lock_bounded(paths: BoxPaths, lock_path: Path, deadline: float) -> Iterator[None]:
    """Like root_lock, but polls without blocking until the monotonic
    `deadline`, then raises LockBusy. Nothing was changed when it raises."""
    fd = open_root_lock(paths, lock_path)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise LockBusy(str(lock_path)) from None
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


@contextmanager
def root_lock(paths: BoxPaths, lock_path: Path,
              on_wait: Callable[[], None] | None = None) -> Iterator[None]:
    """Hold a root-only lock (upgrade.lock, say) exclusively for the block.
    Blocking; `on_wait` is called once, before blocking, only when it is held.
    Opened by open_root_lock, so it stays root's 0600 and is never handed
    to deploy (the upgrade shim refuses a lock that is not root's)."""
    fd = open_root_lock(paths, lock_path)
    try:
        if on_wait is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                on_wait()
                fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
