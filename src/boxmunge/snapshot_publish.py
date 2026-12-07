# SPDX-License-Identifier: Apache-2.0
"""Sign a finished snapshot and publish it with its signature.

A snapshot is encrypted into a temp file in its backups/ (backup.
encrypt_to_temp). Before it gets its name, root's backup signer signs that
temp (signer_client.sign), and the signature (the sidecar, which the signer
only prints) is published first, as ``<snapshot>.sig`` (backup.sidecar_path),
then the snapshot itself. Both names are taken with publish_new, which
replaces nothing. So a published snapshot always has its signature: a
signer that refuses, or a sidecar that cannot be stored, removes the temp
and publishes nothing. An interruption between the two names leaves an
orphan sidecar, which the next backup's sweep removes (backup_dump).

A broken signer is found before the dump (SignerCheck.require), so a run
that cannot sign stops before anything is dumped or stopped. backup-all
asks once per run.
"""
from __future__ import annotations

import os
from pathlib import Path

import boxmunge.backup as _backup
from boxmunge import signer_client
from boxmunge.backup import (
    SIG_TEMP_PREFIX, TEMP_SUFFIX, BackupError, SnapshotUnconfirmed, fchown_for_system_container,
    publish_new, sidecar_path,
)
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.fs_tree import mkstemp_beneath
from boxmunge.paths import BoxPaths
from boxmunge.signer_client import SignerError, SignerInfo


class SnapshotNotStored(BackupError):
    """Nothing was published: the message says why and what to do."""


class SignerCheck:
    """signer_client.check, asked at most once: one per backup run, one per
    backup-all run for all its projects. A failure is kept and given to each
    project's backup in turn, so each records the same cause."""

    def __init__(self, paths: BoxPaths) -> None:
        self._paths = paths
        self._outcome: SignerInfo | SignerError | None = None

    def require(self) -> SignerInfo:
        """The signer's answer. Raises SnapshotNotStored when it cannot sign."""
        if self._outcome is None:
            try:
                self._outcome = signer_client.check(self._paths)
            except SignerError as e:
                self._outcome = e
        if isinstance(self._outcome, SignerError):
            raise SnapshotNotStored(f"the backup signer cannot sign: {self._outcome}")
        return self._outcome


def store_snapshot(paths: BoxPaths, project: str, dump: Path, final: Path) -> None:
    """Encrypt ``dump`` and publish it, signed, as ``final``. The dump is
    removed once encrypted, before the signer runs; on a failure before
    that it is the caller's to remove.

    Raises SnapshotUnconfirmed when both names were taken and what follows
    failed (the snapshot is stored); any other BackupError or OSError means
    nothing was published.
    """
    temp = _backup.encrypt_to_temp(dump, final.parent, paths)
    try:
        unlink_nofollow(dump, missing_ok=True)
    except BaseException:
        unlink_nofollow(temp, missing_ok=True)
        raise
    publish_signed(paths, project, temp, final)


def publish_signed(paths: BoxPaths, project: str, temp: Path, final: Path) -> None:
    """Sign the finished ``temp`` and publish it as ``final``, its sidecar
    first. Every failure before the snapshot has its name removes the temp
    and any sidecar written: nothing is published (SnapshotNotStored, or
    publish_new's BackupError). SnapshotUnconfirmed: both are published,
    and one of them could not be confirmed on disk."""
    sidecar = sidecar_path(final)
    try:
        try:
            signature = signer_client.sign(paths, project, temp.name, final.name)
        except SignerError as e:
            raise SnapshotNotStored(f"the backup signer did not sign it: {e}") from None
        unconfirmed = _publish_sidecar(paths, signature, sidecar)
    except BaseException:
        unlink_nofollow(temp, missing_ok=True)
        raise
    try:
        publish_new(temp, final)
    except SnapshotUnconfirmed:
        raise   # stored, with its signature; the message says what is left over
    except BackupError:
        # The name was not taken: the sidecar signs nothing published.
        unlink_nofollow(temp, missing_ok=True)
        unlink_nofollow(sidecar, missing_ok=True)
        raise
    except BaseException:
        # Interrupted, perhaps after the link: the sidecar stays (an orphan,
        # swept, if the snapshot has no name), never a snapshot without it.
        unlink_nofollow(temp, missing_ok=True)
        raise
    if unconfirmed is not None:
        raise unconfirmed


def _publish_sidecar(paths: BoxPaths, signature: bytes, sidecar: Path,
                     ) -> SnapshotUnconfirmed | None:
    """Write the signature to a ``.sig-*.tmp`` temp, the platform owner's
    and 0600 like the snapshot, and give it the sidecar's name. Raises
    SnapshotNotStored, leaving neither the temp nor the sidecar. Returns
    publish_new's SnapshotUnconfirmed when the sidecar has its name but that
    is not confirmed: the caller publishes the snapshot, then raises it."""
    try:
        fd, tmp = mkstemp_beneath(sidecar.parent, prefix=SIG_TEMP_PREFIX,
                                  suffix=TEMP_SUFFIX)
    except OSError as e:
        raise SnapshotNotStored(f"its signature could not be written: {e}") from e
    try:
        try:
            fchown_for_system_container(fd, paths)
            view = memoryview(signature)
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        publish_new(tmp, sidecar)
    except SnapshotUnconfirmed as e:
        return e
    except (BackupError, OSError) as e:
        unlink_nofollow(tmp, missing_ok=True)
        raise SnapshotNotStored(f"its signature could not be stored: {e}") from e
    except BaseException:
        unlink_nofollow(tmp, missing_ok=True)
        raise
    return None
