# SPDX-License-Identifier: Apache-2.0
"""Checks restore makes before it touches production (audit C-09).

``restore`` decrypts and verifies the chosen snapshot, and takes a safety
snapshot of the current data, while production is still running. Only then
does it stop anything. A snapshot that does not decrypt or unpack, or a
current state that cannot be saved first, leaves production untouched.
"""
from __future__ import annotations

import gzip
import os
import tarfile
import zlib
from pathlib import Path

from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.backup import BackupError, BackupKind, backup_filename
from boxmunge.backup_dump import execute_dump
from boxmunge.paths import BoxPaths
from boxmunge.snapshot_publish import SignerCheck, SnapshotNotStored, store_snapshot
from boxmunge.tar_bounds import BoundedTarInfo, bounded_members

_READ_CHUNK = 1 << 20


class RestoreError(Exception):
    """A restore step failed."""


def verify_plaintext(fd: int) -> None:
    """Raise RestoreError unless the decrypted snapshot looks restorable.

    ``fd``: decrypted_snapshot's descriptor, read from the start; its
    offset is left at 0 for the restore. It must be non-empty. A gzip
    stream must decompress to the end (catches truncation and corruption),
    and a tar archive must read to its end within tar_bounds' limits (too
    many entries, or too large an extended header, is refused, never
    held). Other formats (a plain SQL dump, say) can only be checked for
    size; the project's restore_command is the final judge of their
    contents.
    """
    with os.fdopen(os.dup(fd), "rb") as f:
        f.seek(0)
        if os.fstat(f.fileno()).st_size == 0:
            raise RestoreError("decrypted snapshot is empty")
        magic = f.read(2)
        f.seek(0)
        try:
            if magic == b"\x1f\x8b":
                with gzip.GzipFile(fileobj=f, mode="rb") as g:
                    while g.read(_READ_CHUNK):
                        pass
            else:
                _verify_tar(f)
        except (OSError, EOFError, zlib.error, tarfile.TarError) as e:
            raise RestoreError(f"decrypted snapshot does not unpack: {e}") from e
    # The dup shares the offset; a buffered seek may not reach it.
    os.lseek(fd, 0, os.SEEK_SET)


def _verify_tar(f) -> None:  # noqa: ANN001 — a binary file object
    """Read a tar (plain, bz2 or xz) to its end, bounded. The dump is the
    backup service's output, so the first header is read with the bounds
    too (tarfile.is_tarfile would read it unbounded). A stream whose first
    header is not one is not a tar: nothing more is checked."""
    try:
        tar = tarfile.open(fileobj=f, mode="r|*", tarinfo=BoundedTarInfo)
    except tarfile.ReadError:
        return  # not a tar: a plain SQL dump, say
    with tar:
        for _ in bounded_members(tar):
            pass


def safety_signer(paths: BoxPaths) -> SignerCheck:
    """The backup signer, asked now whether it can sign the safety snapshot:
    before restore starts anything for its dump. Raises RestoreError."""
    signer = SignerCheck(paths)
    try:
        signer.require()
    except SnapshotNotStored as e:
        raise RestoreError(
            f"pre-restore safety snapshot not taken: {e} (or use --no-safety-snapshot "
            f"to restore without one)"
        ) from e
    return signer


def take_safety_snapshot(
    project_name: str, paths: BoxPaths, dump_command: str, service: str,
    signer: SignerCheck | None = None,
) -> Path:
    """Dump and encrypt the project's current data next to its backups.

    It is an ordinary snapshot of kind ``prerestore``, signed like every
    other (snapshot_publish), so ``restore`` can list and restore it. A
    backup signer that cannot sign stops it before the dump (``signer``: the
    check restore already made, safety_signer; None asks now). It is never
    pruned here, because pruning before the restore could delete the very
    snapshot being restored; ``restore`` prunes this kind after it succeeds.
    """
    if not dump_command:
        raise RestoreError(
            "cannot take a pre-restore safety snapshot: backup.dump_command "
            "is not set in the manifest (use --no-safety-snapshot to restore "
            "without one)"
        )
    signer = signer or safety_signer(paths)
    try:
        raw = execute_dump(paths, project_name, dump_command, service)
    except BackupError as e:
        raise RestoreError(
            f"pre-restore safety snapshot failed: {e} (fix the service, or "
            f"use --no-safety-snapshot to restore without one)"
        ) from e
    try:
        out = paths.project_backups(project_name) / backup_filename(project_name, BackupKind.PRERESTORE)
        store_snapshot(paths, project_name, raw, out, signer)
    except (BackupError, FileNotFoundError) as e:
        raise RestoreError(f"pre-restore safety snapshot failed: {e}") from e
    finally:
        unlink_nofollow(raw, missing_ok=True)
    return out
