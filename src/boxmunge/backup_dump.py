# SPDX-License-Identifier: Apache-2.0
"""Run a project's backup dump command and own the plaintext it produces.

The dump runs inside the project's backup service via ``docker compose exec``
and streams to a 0600 ``.dump-*`` file in the project's backups dir, where it
stays as plaintext until it is encrypted. Every dump runs under the project
lock, so any ``.dump-*`` file found while holding that lock was stranded by a
process that died without unwinding (SIGKILL, power loss).
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import boxmunge.backup as _backup
from boxmunge.fs_tree import mkdir_nofollow, mkstemp_beneath
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.backup import (
    BACKUP_CMD_TIMEOUT, ENCRYPT_TEMP_PREFIX, SIDECAR_SUFFIX, SIG_TEMP_PREFIX, TEMP_SUFFIX,
    BackupError, parse_snapshot,
)
from boxmunge.backup_offline import run_offline
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import clean
from boxmunge.service_exec import ServiceCommandTimeout, run_in_service

DUMP_PREFIX = ".dump-"


def execute_dump(
    paths: BoxPaths, project_name: str, dump_command: str, service: str,
    compose_file: Path | None = None, *, offline: bool = False, plugin_publisher: dict | None = None,
) -> Path:
    """Run the dump command inside the project container and capture output.
    ``compose_file``: see service_exec.run_in_service. ``offline``: the
    service is stopped, and the dump runs in a one-off container of it
    instead (backup_offline), over production's own files.

    This function removes the plaintext on every failure; once it returns
    the path, removing it is the caller's job.
    """
    project_dir = paths.project_dir(project_name)
    backups_dir = paths.project_backups(project_name)
    if not backups_dir.exists():
        mkdir_nofollow(backups_dir)
        # Created as root by a root-run backup, it would lock deploy out.
        _backup.chown_for_system_container(backups_dir, paths)
    fd, raw_path = mkstemp_beneath(backups_dir, prefix=DUMP_PREFIX, suffix=".tar.gz")
    handed_off = False
    try:
        # Written and chowned through mkstemp's descriptor, never reopened by
        # name: the backups dir is deploy-writable, and a root-run backup
        # reopening a swapped-in symlink would overwrite its target.
        # Deploy-owned like every backup temp, so a deploy-run backup can
        # handle what a root-run one left (age reads it through a no-follow
        # descriptor, never by name: backup.encrypt_to_temp).
        with os.fdopen(fd, "wb") as outf:
            _backup.fchown_for_system_container(outf.fileno(), paths)
            try:
                if plugin_publisher is not None:
                    from boxmunge.plugin_storage import dump
                    result = dump(project_name, plugin_publisher, outf, BACKUP_CMD_TIMEOUT)
                elif offline:
                    if compose_file is not None:
                        raise BackupError("an offline dump runs production's own files; "
                                          f"{compose_file} was named instead")
                    result = run_offline(
                        paths, project_name, service, dump_command,
                        timeout=BACKUP_CMD_TIMEOUT, component="backup", stdout=outf,
                        stderr=subprocess.PIPE)
                else:
                    result = run_in_service(
                        project_dir, project_name, service, dump_command,
                        timeout=BACKUP_CMD_TIMEOUT, stdout=outf, stderr=subprocess.PIPE,
                        compose_file=compose_file,
                    )
            except ServiceCommandTimeout as e:
                # The project lock is held for the whole dump; without a bound
                # a stuck database would also stall every later backup-all run.
                raise BackupError(
                    f"Dump command {e} (service {service!r}). Check that the "
                    "service is responsive and the dump_command finishes on its own."
                ) from e
            except (OSError, ValueError, subprocess.SubprocessError) as e:
                raise BackupError(f"Dump command could not run: {e}") from e
            if result.returncode != 0:
                stderr = result.stderr.decode("utf-8", errors="replace") if result.stderr else ""
                raise BackupError(f"Dump command failed: {clean(stderr)}")
            # The caller encrypts and removes the dump by name, so the name
            # must still be the file written here.
            written, named = os.fstat(outf.fileno()), os.lstat(raw_path)
            if (written.st_dev, written.st_ino) != (named.st_dev, named.st_ino):
                raise BackupError(f"{raw_path} was replaced while the dump ran; refusing to use it")
        handed_off = True
        return raw_path
    finally:
        if not handed_off:
            unlink_nofollow(raw_path, missing_ok=True)


def remove_stale_dumps(paths: BoxPaths, project_name: str) -> list[tuple[str, Path, bool]]:
    """Delete what a dead backup stranded: plaintext dumps, encryption and
    signature temps, and sidecars whose snapshot is gone (an interruption
    between the two publishes, or a prune). Returns (what it was, path,
    removed) for each: only a regular file is removed; anything else at
    such a name (a directory, a link) is left alone for the caller to
    report. Call under the project lock: every backup's temps are made
    under it, so none found then is in use."""
    backups_dir = paths.project_backups(project_name)
    if not backups_dir.exists():
        return []
    found: list[tuple[str, Path, bool]] = []
    for p in sorted(backups_dir.iterdir()):
        what = _stale_kind(p, project_name)
        if what is None:
            continue
        try:
            regular = stat.S_ISREG(p.lstat().st_mode)
        except FileNotFoundError:
            continue
        if regular:
            unlink_nofollow(p, missing_ok=True)
        found.append((what, p, regular))
    return found


def _stale_kind(path: Path, project_name: str) -> str | None:
    name = path.name
    if name.startswith(DUMP_PREFIX):
        return "stale plaintext dump"
    if name.startswith(ENCRYPT_TEMP_PREFIX) and name.endswith(TEMP_SUFFIX):
        return "unsigned encryption temp"
    if name.startswith(SIG_TEMP_PREFIX) and name.endswith(TEMP_SUFFIX):
        return "signature temp"
    if name.endswith(SIDECAR_SUFFIX) and _orphan_sidecar(path, project_name):
        return "signature with no snapshot"
    return None


def _orphan_sidecar(path: Path, project_name: str) -> bool:
    """A sidecar named for one of this project's snapshots, which is gone."""
    snapshot = path.with_name(path.name.removesuffix(SIDECAR_SUFFIX))
    return parse_snapshot(snapshot, project_name) is not None and not os.path.lexists(snapshot)
