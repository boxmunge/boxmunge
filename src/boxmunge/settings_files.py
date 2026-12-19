# SPDX-License-Identifier: Apache-2.0
"""The files the box settings live in, and how a change to them is made.

Off-site backup and Pushover alerts live in boxmunge.yml and rclone.conf.
`backup-remote set` (root, at the terminal) and the setup helper (root,
for the dashboard) both change them through offsite_settings and
alerts_settings, which take `held` here: the backup-remote root lock, so
two changes never interleave. A change approved earlier names the
`version` it was approved against; under the lock a changed version
refuses with Stale and nothing is written.
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from boxmunge.fileutil import RenamedNotSyncedError, atomic_write_bytes
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.lock_file import LockBusy, root_lock, root_lock_bounded
from boxmunge.paths import BoxPaths

LOCK_WAIT = 5.0


class Refused(Exception):
    """A settings change stops, changing nothing; the message says why and
    never holds a secret."""


class Stale(Refused):
    """The settings changed since the change was approved."""


class Busy(Refused):
    """Another settings change holds the lock."""


def version(paths: BoxPaths) -> str:
    """sha256 over boxmunge.yml and rclone.conf as they are now (a missing
    file counts as empty)."""
    digest = hashlib.sha256()
    for path in (paths.config_file, paths.rclone_config):
        try:
            body = read_text_nofollow(path).encode("utf-8")
        except FileNotFoundError:
            body = b""
        digest.update(hashlib.sha256(body).digest())
    return digest.hexdigest()


@contextmanager
def held(paths: BoxPaths, expect_version: str | None, *, wait: bool) -> Iterator[None]:
    """Hold the settings lock; with `expect_version`, refuse (Stale) when the
    files changed since. `wait=False` gives up after LOCK_WAIT seconds (Busy)."""
    try:
        lock = (root_lock(paths, paths.backup_remote_lock) if wait else
                root_lock_bounded(paths, paths.backup_remote_lock, time.monotonic() + LOCK_WAIT))
        with lock:
            if expect_version is not None and version(paths) != expect_version:
                raise Stale("the box settings changed after this change was approved (edited "
                            "at the terminal, say). Nothing was changed. Look at the settings "
                            "again and request a fresh approval")
            yield
    except LockBusy as e:
        raise Busy("another change to the box settings is in progress (backup-remote set at "
                   "the terminal, say). Nothing was changed. Try again when it finishes") from e


def stat_and_text(path: Path) -> tuple[os.stat_result, str]:
    try:
        st = os.lstat(path)
        return st, read_text_nofollow(path)
    except FileNotFoundError as e:
        raise Refused(f"{path} does not exist; the installer makes it. Re-run the "
                      f"installer (sudo bash boxmunge-install.sh), then try again") from e
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f"{path} cannot be read: {e}") from e


def write(path: Path, st: os.stat_result, text: str, mode: int) -> None:
    """Replace path atomically with the old file's owner. A file renamed into
    place whose directory sync failed holds the new text: said, not raised."""
    try:
        atomic_write_bytes(path, text.encode("utf-8"), mode=mode,
                           owner=(st.st_uid, st.st_gid), refuse_link=True)
    except RenamedNotSyncedError as e:
        print(f"WARN: {path} is written, but its directory could not be synced ({e}); "
              f"a crash before the next sync could bring back the old file.", file=sys.stderr)
