# SPDX-License-Identifier: Apache-2.0
"""Health check: can this box still sign its backups, and are they signed?

Run as root (root's five-minute health tick, whose record deploy's `health` shows, or an
upgrade's probation), it warns when:
- the signer says it cannot sign (signer_client.check: the key or its
  public record missing, unreadable or not matching, the wrapper absent or
  failing), with the signer's own cause and fix;
- deploy's sudo rule has no entry for the signer (so deploy's backups
  would fail at the signing step);
- snapshots adopted at an upgrade are still waiting (backup_adopt.queued;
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
        return HealthCheck(NAME, "skip", "needs root; root's health timer checks it")
    if not paths.bin.is_dir():
        return HealthCheck(NAME, "skip", f"no {paths.bin}: not an installed box")
    problems: list[str] = []
    try:
        signer_client.check(paths, HEALTH_TIMEOUT)
    except signer_client.SignerError as e:
        problems.append(f"the backup signer cannot sign ({e}); until then new backups fail")
    problems += _sudo_entry(paths, sudoers)
    waiting, in_queue = _pending(paths)
    problems += waiting
    unsigned_newest, older, older_queued = _unsigned(paths, in_queue or {})
    problems += unsigned_newest
    note = ""
    if older_queued:
        note += (f"; {older_queued} older snapshot(s) wait in the adoption queue (the health "
                 f"timer's check-all signs them, every 5 minutes)")
    if older:
        note += (f"; {older} older snapshot(s) have no signature file"
                 + ("" if in_queue is None else " and are not queued") +
                 " (restoring one needs --allow-unsigned)")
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


def _pending(paths: BoxPaths) -> tuple[list[str], dict[str, frozenset[str]] | None]:
    """(problems, the queued snapshot names per project; None when the
    record cannot be read, which the problems name)."""
    try:
        waiting = backup_adopt.queued(paths)
        lost = backup_adopt.dropped(paths)
    except backup_adopt.RecordError as e:
        return [str(e)], None
    problems = []
    if waiting:
        problems.append(f"{sum(map(len, waiting.values()))} snapshot(s) of {len(waiting)} "
                        f"project(s) ({', '.join(waiting)}) still wait to be signed after the "
                        f"upgrade; root's check-all retries them every 5 minutes, and one never "
                        f"adopted needs --allow-unsigned to restore")
    if lost:
        problems.append(backup_adopt.not_queued(lost))
    return problems, waiting


def _signed(snapshot: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(sidecar_path(snapshot)).st_mode)
    except FileNotFoundError:
        return False


def _unsigned(paths: BoxPaths, in_queue: dict[str, frozenset[str]],
              ) -> tuple[list[str], int, int]:
    """(a problem for each project whose newest snapshot is unsigned and not
    queued for adoption (a queued one is in the pending line), the other
    recent unsigned snapshots not queued, and those queued)."""
    newest, older, older_queued = [], 0, 0
    for project in deployed_projects(paths):
        recent = dated_snapshots(paths.project_backups(project), project)[-RECENT:]
        if not recent:
            continue
        queue = in_queue.get(project, frozenset())
        last = recent[-1][2]
        if not _signed(last) and last.name not in queue:
            newest.append(f"{project}: its newest snapshot {last.name} has no signature file "
                          f"(`boxmunge backup {project}` makes a signed one)")
        for _at, _kind, path in recent[:-1]:
            if not _signed(path):
                if path.name in queue:
                    older_queued += 1
                else:
                    older += 1
    return newest, older, older_queued
