# SPDX-License-Identifier: Apache-2.0
"""Keep unattached anonymous data outside the old daemon root before deleting it.

The archive is verified, synced and journalled before Docker may remove the
volume. An interrupted, unjournalled archive is always made again. A saved
archive is checked again on resume, including when removal was interrupted.
These archives survive both migration commit and rollback.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Callable

from boxmunge.docker_run import run as _run
from boxmunge.fileutil import fsync_dir
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.fs_tree import rename_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.userns.images import ensure_dir
from boxmunge.userns.inventory import Inventory, VolumeEntry
from boxmunge.userns.journal import Journal
from boxmunge.userns.switch import MigrationError

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_TIMEOUT = 3600


class OrphanError(MigrationError):
    """An orphan's data cannot safely be archived or removed."""


def gnu_tar_problem() -> str | None:
    """Why `tar` cannot archive orphans (it must be GNU tar: pax with numeric
    owners, xattrs and ACLs), or None."""
    try:
        out = subprocess.run(["tar", "--version"], capture_output=True, text=True,
                             timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        found = str(e)
    else:
        # busybox prints a multi-line usage on stderr: its first line is enough.
        found = (out.stdout.splitlines() or out.stderr.strip().splitlines() or [""])[0]
        if out.returncode == 0 and found.startswith("tar (GNU tar)"):
            return None
    return (f"orphan anonymous volumes are archived with GNU tar (numeric owners, xattrs, "
            f"ACLs), but tar --version gives {found!r}; install GNU tar (apt-get install "
            f"tar), then retry")


def _orphans(inv: Inventory) -> list[VolumeEntry]:
    return [v for v in inv.volumes if v.anonymous and v.has_data and not v.attached]


def _source(inv: Inventory, volume: VolumeEntry) -> Path:
    if not _NAME.fullmatch(volume.name) or volume.driver != "local" or volume.options:
        raise OrphanError(f"volume {volume.name!r} is not a plain local volume; "
                          "copy its data into a plain local volume and retry")
    root = Path(inv.root)
    expected = root / "volumes" / volume.name / "_data"
    if Path(volume.mountpoint) != expected:
        raise OrphanError(f"volume {volume.name}: its mountpoint is not {expected}; "
                          "check the volume's Docker metadata before retrying")
    for path in (root, root / "volumes", expected.parent, expected):
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode):
            raise OrphanError(f"{path} is not a real directory; fix it before retrying")
        # _data belongs to the service's numeric user; only its ancestors
        # must belong to root and be protected against replacement.
        if path != expected and (st.st_uid != os.geteuid() or st.st_mode & 0o022):
            raise OrphanError(f"{path} must be owned by uid {os.geteuid()} and not writable "
                              "by other users; fix its ownership and mode before retrying")
    return expected


def _walk_error(error: OSError) -> None:
    raise error


def archive_bytes(inv: Inventory) -> int:
    """Conservative uncompressed tar space, including sparse files and xattrs.

    st_blocks would underestimate sparse files: these archives deliberately
    do not use sparse tar extensions. Allow headers and long names for each
    entry as well as the tar record padding; the disk check adds its margin.
    """
    total = 0
    for volume in _orphans(inv):
        try:
            source = _source(inv, volume)
        except FileNotFoundError:
            continue  # a pre-downtime recheck may use the pre-archive inventory
        dev = source.stat().st_dev
        total += 10240
        for parent, dirs, files in os.walk(source, followlinks=False, onerror=_walk_error):
            dirs[:] = [n for n in dirs if os.lstat(Path(parent) / n).st_dev == dev]
            for path in [Path(parent), *(Path(parent) / n for n in files),
                         *(Path(parent) / n for n in dirs
                           if (Path(parent) / n).is_symlink())]:
                st = os.lstat(path)
                if st.st_dev != dev:
                    continue
                total += 16384 + 2 * len(os.fsencode(path))
                if stat.S_ISREG(st.st_mode):
                    total += ((st.st_size + 511) // 512) * 512
                if hasattr(os, "listxattr"):
                    total += 2 * sum(len(os.fsencode(name)) + len(os.getxattr(
                        path, name, follow_symlinks=False)) for name in os.listxattr(
                            path, follow_symlinks=False))
    return total


def _checked_archive(path: Path, expected_size: int | None = None) -> int:
    fd = open_regular_nofollow(path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600
                or (expected_size is not None and st.st_size != expected_size)):
            raise OrphanError(f"{path} is not the recorded root-only archive; "
                              "restore it before retrying; the volume was not removed")
        _run(["tar", "-tf", str(path)], capture=True, timeout=_TIMEOUT)
        os.fsync(fd)
        return st.st_size
    finally:
        os.close(fd)


def _archive(source: Path, archive: Path) -> int:
    partial = archive.with_suffix(".partial")
    # The private directory is root's, but never follow a stale partial link.
    if os.path.lexists(partial):
        st = os.lstat(partial)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise OrphanError(f"{partial} is not root's regular file; remove it and retry")
        unlink_nofollow(partial)
    fd = open_regular_nofollow(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    _run(["tar", "--create", "--file", str(partial), "--numeric-owner", "--xattrs",
          "--acls", "--format=pax", "--one-file-system", "--directory", str(source), "."],
         capture=True, timeout=_TIMEOUT)
    size = _checked_archive(partial)
    rename_nofollow(partial, archive)
    fsync_dir(archive.parent)
    return size


def archive_orphans(paths: BoxPaths, inv: Inventory, journal: Journal,
                    save: Callable[[], None]) -> list[Path]:
    """Archive each orphan on the old daemon, then ask Docker to remove it."""
    volumes = _orphans(inv)
    if not volumes:
        return []
    directory = paths.upgrade_root / "userns-orphans"
    ensure_dir(directory)
    out = []
    for volume in volumes:
        if not _NAME.fullmatch(volume.name):
            raise OrphanError(f"invalid volume name {volume.name!r}; check Docker's metadata")
        archive = directory / f"{volume.name}.tar"
        key = f"orphan:{volume.name}"
        recorded = journal.items.get(key)
        if recorded is None:
            size = _archive(_source(inv, volume), archive)
            journal.items[key] = f"archived {archive} {size}"
            save()  # durable archive and journal before the first removal
        else:
            prefix = f"archived {archive} "
            if not recorded.startswith(prefix) or not recorded[len(prefix):].isdigit():
                raise OrphanError(f"{key} does not record the expected archive; "
                                  "restore its journal entry before retrying")
            _checked_archive(archive, int(recorded[len(prefix):]))
        # A kill after removal but before the next phase may leave an old
        # inventory. A listing distinguishes absence from a failed daemon.
        found = _run(["docker", "volume", "ls", "-q", "--filter",
                      f"name=^{volume.name}$"], capture=True).stdout.split()
        if volume.name in found:
            _run(["docker", "volume", "rm", volume.name], capture=True)
        print(f"  Archived orphan anonymous volume {volume.name}: {archive}")
        out.append(archive)
    return out


def orphan_paths(journal: Journal) -> list[Path]:
    """Archive paths for the migration's final report and alert."""
    return [Path(value.removeprefix("archived ").rsplit(" ", 1)[0])
            for key, value in sorted(journal.items.items())
            if key.startswith("orphan:") and value.startswith("archived ")]
