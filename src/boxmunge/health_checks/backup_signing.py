# SPDX-License-Identifier: Apache-2.0
"""Health check: can this box still sign its backups, and are they signed?

Run as root (an upgrade's probation, or a supervisor's `sudo boxmunge-server health`), it warns when:
- the signer says it cannot sign (signer_client.check: the key or its
  public record missing, unreadable or not matching, the wrapper absent or
  failing), with the signer's own cause and fix;
- deploy's sudo rule has no entry for the signer (so deploy's backups
  would fail at the signing step);
- snapshots adopted at an upgrade are still waiting (backup_adopt.pending;
  root's check-all retries them), or were not queued because the pending
  list was full (backup_adopt.dropped; named until that retry is done);
- a project's newest snapshot has no signature file (older unsigned ones
  are counted in the message, not warned about).

Run as deploy it skips: the signer, adoption record and sudo rule are
root's to check. A problem in backup_signing.trusted is host-config's.

Warns, never errors: a new check has no pre-upgrade baseline, so an error
from it during probation would roll back the release that introduces it
(tests/shim/test_upgrade_health.sh covers the shim side). A signer that
fails a backup already alerts through the backup's own failure alert.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge import backup_adopt, signer_client
from boxmunge.backup import dated_snapshots, sidecar_path
from boxmunge.backup_evidence import deployed_projects
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.fs_walk import running_as_root
from boxmunge.health_checks.platform_files import SUDOERS_FILE

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "backup-signing"
RECENT = 30   # newest snapshots examined per project
HEALTH_TIMEOUT = 10   # seconds: a hung signer must not eat the post-swap health budget
_SHOWN = 5


def check_backup_signing(paths: BoxPaths, *, sudoers: Path = SUDOERS_FILE) -> HealthCheck:
    if not running_as_root():
        return HealthCheck(NAME, "skip", "needs root; `sudo boxmunge-server health` checks it")
    if not paths.bin.is_dir():
        return HealthCheck(NAME, "skip", f"no {paths.bin}: not an installed box")
    problems: list[str] = []
    try:
        signer_client.check(paths, HEALTH_TIMEOUT)
    except signer_client.SignerError as e:
        problems.append(f"the backup signer cannot sign ({e}); until then new backups fail")
    problems += _sudo_entry(paths, sudoers)
    problems += _pending(paths)
    unsigned_newest, older = _unsigned(paths)
    problems += unsigned_newest
    note = (f"; {older} older snapshot(s) have no signature file (restoring one needs "
            f"--allow-unsigned)" if older else "")
    if problems:
        more = f" (and {len(problems) - _SHOWN} more)" if len(problems) > _SHOWN else ""
        return HealthCheck(NAME, "warn", "; ".join(problems[:_SHOWN]) + more + note)
    return HealthCheck(NAME, "ok", "the backup signer works and the newest snapshots are signed"
                       + note)


def _sudo_entry(paths: BoxPaths, sudoers: Path) -> list[str]:
    """deploy's sudo rule must name the signer's two verbs. A missing or
    unreadable file is platform-files' to report."""
    try:
        text = read_text_nofollow(sudoers)
    except (OSError, UnicodeDecodeError):
        return []
    for line in text.splitlines():
        if "boxmunge-backup-sign check" in line and "boxmunge-backup-sign sign" in line:
            return []
    return [f"{sudoers} has no entry for the backup signer, so deploy's backups cannot be "
            f"signed; `sudo {paths.bin}/boxmunge-upgrade install-sudoers` rewrites it"]


def _pending(paths: BoxPaths) -> list[str]:
    try:
        waiting = backup_adopt.pending(paths)
        lost = backup_adopt.dropped(paths)
    except backup_adopt.RecordError as e:
        return [str(e)]
    problems = []
    if waiting:
        problems.append(f"{sum(waiting.values())} snapshot(s) of {len(waiting)} project(s) "
                        f"({', '.join(waiting)}) still wait to be signed after the upgrade; "
                        f"root's check-all retries them every few minutes, and one never "
                        f"adopted needs --allow-unsigned to restore")
    if lost:
        problems.append(backup_adopt.not_queued(lost))
    return problems


def _signed(snapshot: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(sidecar_path(snapshot)).st_mode)
    except FileNotFoundError:
        return False


def _unsigned(paths: BoxPaths) -> tuple[list[str], int]:
    """(a problem for each project whose newest snapshot is unsigned, the
    unsigned snapshots among the other recent ones)."""
    newest, older = [], 0
    for project in deployed_projects(paths):
        recent = dated_snapshots(paths.project_backups(project), project)[-RECENT:]
        if not recent:
            continue
        last = recent[-1][2]
        if not _signed(last):
            newest.append(f"{project}: its newest snapshot {last.name} has no signature file "
                          f"(`boxmunge backup {project}` makes a signed one)")
        older += sum(1 for _at, _kind, path in recent[:-1] if not _signed(path))
    return newest, older
