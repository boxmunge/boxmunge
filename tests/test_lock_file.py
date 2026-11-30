# SPDX-License-Identifier: Apache-2.0
"""Shared lock files (lock_file.LockFile): reached without following a link
deploy planted, and held only while the name is the file locked, so a lock
file swapped between a process's open and its flock never leaves two
holders. Root-only locks are tested with their one user, container-update
(test_container_update_dir.py)."""
from __future__ import annotations

import fcntl
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import fs_nofollow
from boxmunge.fileutil import exclusive_lock, project_lock
from boxmunge.lock_file import SWAP_RETRIES, LockFile, LockSwappedError
from boxmunge.paths import BoxPaths


def _swap(path: Path) -> None:
    """Replace the lock file at ``path`` with a fresh inode, as deploy can."""
    fresh = path.with_name("fresh")
    fresh.write_text("")
    os.replace(fresh, path)


def _swapping_flock(path: Path, times: int):
    """fcntl.flock that, after each of its first ``times`` exclusive takes,
    swaps the lock file: another opener of the name now locks another inode."""
    real = fcntl.flock
    left = [times]

    def flock(fd, op):
        real(fd, op)
        if op & fcntl.LOCK_EX and left[0]:
            left[0] -= 1
            _swap(path)
    return patch("boxmunge.lock_file.fcntl.flock", flock)


def test_a_lock_swapped_once_is_taken_again_on_the_name(tmp_path) -> None:
    path = tmp_path / ".x.lock"
    with LockFile(path) as lock, _swapping_flock(path, 1):
        assert lock.acquire(fcntl.LOCK_EX)
        assert os.fstat(lock.fd).st_ino == path.stat().st_ino
        # A second opener of the name finds it held.
        with LockFile(path) as other:
            assert not other.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_a_lock_swapped_every_time_fails_loudly(tmp_path) -> None:
    path = tmp_path / ".x.lock"
    ran = []
    with _swapping_flock(path, SWAP_RETRIES), pytest.raises(LockSwappedError,
                                                             match="replaced or removed"):
        with exclusive_lock(path):
            ran.append(True)
    assert ran == []


def test_a_lock_removed_after_the_flock_is_taken_again(tmp_path) -> None:
    path = tmp_path / ".x.lock"
    real = fcntl.flock
    removed = []

    def flock(fd, op):
        real(fd, op)
        if op & fcntl.LOCK_EX and not removed:
            removed.append(True)
            path.unlink()
    with LockFile(path) as lock, patch("boxmunge.lock_file.fcntl.flock", flock):
        assert lock.acquire(fcntl.LOCK_EX)
        assert os.fstat(lock.fd).st_ino == path.stat().st_ino


def test_a_project_lock_swapped_every_time_runs_nothing(tmp_path) -> None:
    paths = BoxPaths(root=tmp_path / "bm")
    paths.state.mkdir(parents=True)
    ran = []
    with _swapping_flock(paths.project_lock_file("app"), SWAP_RETRIES), \
         pytest.raises(LockSwappedError):
        with project_lock("app", paths):
            ran.append(True)
    assert ran == []


def test_a_linked_lock_directory_is_refused_as_root(tmp_path, monkeypatch) -> None:
    """state/secrets-locks swapped for a link: root's open is refused and
    makes no lock file (nor any directory) where the link points."""
    monkeypatch.setattr(fs_nofollow, "_trusted_dir",
                        lambda st: st.st_uid == 0 and not st.st_mode & 0o022)
    paths = BoxPaths(root=tmp_path / "bm")
    paths.state.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    paths.secrets_locks.symlink_to(outside)
    with pytest.raises(OSError):
        with exclusive_lock(paths.project_secrets_lock("app")):
            pass
    with pytest.raises(OSError):
        with exclusive_lock(paths.secrets_locks / "deeper" / "x.lock"):
            pass
    assert list(outside.iterdir()) == []


def test_a_linked_lock_file_is_refused(tmp_path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep")
    victim.chmod(0o600)
    lock = tmp_path / ".x.lock"
    lock.symlink_to(victim)
    with pytest.raises(OSError, match="symlink"):
        LockFile(lock)
    assert victim.stat().st_mode & 0o777 == 0o600 and victim.read_text() == "keep"


def test_a_lock_swapped_for_a_link_surfaces_the_refusal_and_closes_everything(tmp_path) -> None:
    """The reopen after a swap finds a link: its refusal is what is raised
    (not EBADF from closing the descriptor already closed), and the
    directory's descriptor is closed too."""
    from boxmunge.fs_nofollow import NotPlainFileError
    path = tmp_path / ".x.lock"
    victim = tmp_path / "victim"
    victim.write_text("keep")
    real = fcntl.flock
    closed: list[int] = []
    real_close = os.close

    def flock(fd, op):
        real(fd, op)
        if op & fcntl.LOCK_EX and not path.is_symlink():
            path.unlink()
            path.symlink_to(victim)

    def close(fd):
        closed.append(fd)
        real_close(fd)
    lock = LockFile(path)
    dir_fd = lock._dir
    with patch("boxmunge.lock_file.fcntl.flock", flock), \
         patch("boxmunge.lock_file.os.close", close), pytest.raises(NotPlainFileError):
        with lock:
            lock.acquire(fcntl.LOCK_EX)
    assert dir_fd in closed and lock.fd == -1
    assert victim.read_text() == "keep"
