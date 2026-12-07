# SPDX-License-Identifier: Apache-2.0
"""Local snapshots (per kind, across projects) and the off-site archive's settings."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from boxmunge.backup import SNAPSHOT_RETENTION, BackupKind, dated_snapshots
from boxmunge.paths import BoxPaths, InvalidProjectName
from boxmunge.retention.rows import OWNER_BOXMUNGE, Row


def _projects(paths: BoxPaths) -> list[str]:
    try:
        names = sorted(p.name for p in paths.projects.iterdir() if p.is_dir() and not p.is_symlink())
    except FileNotFoundError:
        return []
    valid = []
    for name in names:
        try:
            paths.project_dir(name)
        except InvalidProjectName:
            continue   # not a project directory
        valid.append(name)
    return valid


def collect_local(paths: BoxPaths, max_age: timedelta | None,
                  now: datetime | None = None) -> list[Row]:
    """One row per kind. A project's newest snapshot (across kinds) is never
    removed by backup_max_age, so it is shown as 'newest, kept' and not judged;
    only the others count against the setting."""
    now = now or datetime.now(timezone.utc)
    per_kind: dict[BackupKind, list[tuple[datetime, bool]]] = {}   # (time, newest of its project)
    try:
        for name in _projects(paths):
            snaps = dated_snapshots(paths.project_dir(name) / "backups", name)
            for i, (at, kind, _) in enumerate(snaps):
                per_kind.setdefault(kind, []).append((at, i == len(snaps) - 1))
    except OSError as e:
        return [Row("local snapshots", OWNER_BOXMUNGE, "unreadable", max_age, None,
                    f"cannot list projects: {e.strerror or e}")]
    if not per_kind:
        return [Row("local snapshots", OWNER_BOXMUNGE, "count per kind", max_age, None,
                    "no snapshots")]
    rows = []
    for kind, items in sorted(per_kind.items(), key=lambda kv: kv[0].value):
        times = [at for at, _ in items]
        others = [at for at, keep in items if not keep]
        notes = []
        if max_age is not None:
            would_remove = sum(1 for at in others if now - at > max_age)
            if would_remove:
                notes.append(f"{would_remove} snapshot(s) older than backup_max_age would be removed")
            if min(times) not in others:
                notes.append("oldest is its project's newest snapshot: newest, kept")
        rows.append(Row(
            f"local snapshots: {kind.value}", OWNER_BOXMUNGE,
            (f"count: {SNAPSHOT_RETENTION[kind]} per project" if kind in SNAPSHOT_RETENTION
             else "count: manifest backup.retention per project"),
            max_age, min(times), newest=max(times), judged=min(others) if others else None, kept=True,
            notes=tuple(notes)))
    return rows


def collect_offsite(remote: str | None, max_age: timedelta | None, external: bool) -> Row:
    if not remote:
        return Row("off-site snapshots", OWNER_BOXMUNGE, "no backup_remote configured",
                   max_age, None, "nothing off-site")
    bound = ("expiry by the bucket's own lifecycle rule (backup_remote_lifecycle: external)"
             if external else "none: rclone copy, never deleted" if max_age is None
             else "backup_remote_max_age (expiry job: not available yet)")
    return Row("off-site snapshots", OWNER_BOXMUNGE, f"remote {remote}; {bound}", max_age,
               None, "not checked: this command does not contact the network")
