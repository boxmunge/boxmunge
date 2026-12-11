# SPDX-License-Identifier: Apache-2.0
"""boxmunge backup-sync: copy the encrypted backups off-site."""

import fcntl
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxmunge.backup import dated_snapshots
from boxmunge.backup_alerts import deliver
from boxmunge.backup_evidence import (
    deployed_projects, record_sync_not_expected, record_sync_run, record_synced,
    reporting_unwritten,
)
from boxmunge.config import ConfigError
from boxmunge.host_config_alert import load_for_job
from boxmunge.lock_file import LockFile
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.offsite_expiry import (
    ALL_PROJECTS, LOCK_NAME, ExpiryError, Listing, Plan, check_complete, delete, includes,
    list_remote, plan, present_projects, remote_join, remote_max_age,
)
from boxmunge.holds.offsite_mirror import MirrorError, read_mirror
from boxmunge.offsite_deleted import forget_deleted, recorded_deleted
from boxmunge.paths import BoxPaths
from boxmunge.project_inventory import project_dir_names
from boxmunge.safe_text import line
from boxmunge.system_container import SystemContainerError, SystemTools


_IMMUTABLE_REFUSAL = "immutable file modified"


def _failure_text(error: SystemContainerError) -> str:
    """The error, with a refused overwrite (``--immutable``) explained: rclone
    names the object, but not what it means for the operator."""
    text = str(error)
    refused = [line(ln) for ln in text.splitlines() if _IMMUTABLE_REFUSAL in ln]
    if not refused:
        return text
    return (
        "the remote copy of a snapshot differs from the local file, and was not "
        "overwritten; investigate before syncing again. rclone reported:\n"
        + "\n".join(refused)
    )


def run_backup_sync(paths: BoxPaths, project_name: str | None = None) -> int:
    """Copy encrypted backups to the configured remote with rclone.

    ``rclone copy``, never ``sync``: the remote is an archive, not a mirror,
    so a local prune or ``project-delete`` never deletes an off-site copy.
    With backup_remote_max_age set, the all-projects run then expires what
    is older (offsite_expiry); otherwise retention is the remote's job (a
    bucket lifecycle rule). ``--immutable``: a snapshot is written once
    under a unique name, so a remote object that already exists with different content is never
    overwritten; the sync fails naming it.
    Layout on the remote: ``<remote>/<project>/backups/<snapshot>``, each
    snapshot's signature (``<snapshot>.sig``) beside it: a snapshot is
    copied with its sidecar, as it is pruned with it.

    The all-projects form is the nightly timer's: its outcome is recorded,
    and a failure alerts (backup_alerts); an expiry that fails after a good
    copy is such a failure too. A one-project sync records only that
    project's copy, and never expires anything.
    """
    with reporting_unwritten(paths, notify):
        return _sync(paths, project_name)


def _sync(paths: BoxPaths, project_name: str | None) -> int:
    try:
        config = load_for_job(paths, "backup-sync", reads=("backup_remote",))
    except ConfigError as e:
        # Nothing is recorded: no alert can be sent without the config, and
        # the snapshots keep waiting for their copy, which backup-freshness
        # and the 50-hour alert report once it can be read.
        log_error("backup-sync", f"Config error: {e}", paths)
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    remote = config.get("backup_remote", "")
    refused: str | None = None
    try:
        max_age = remote_max_age(config) if remote and project_name is None else None
    except ExpiryError as e:   # the copy still runs; the run fails at the end
        max_age, refused = None, f"off-site snapshots were not expired: {e}"
    if not remote:
        if project_name is None:
            # The timer runs on every box: no remote is not a failure.
            record_sync_not_expected(paths)
            print("No remote backup configured; nothing to sync.")
            return 0
        print("ERROR: backup_remote not configured in boxmunge.yml", file=sys.stderr)
        return 1

    if project_name:
        src = paths.project_backups(project_name)
        dest = remote_join(remote, project_name, "backups")
        where = "/"
    else:
        src = paths.projects
        dest = remote
        where = ALL_PROJECTS

    print(f"Copying backups to {dest}...")

    from boxmunge.system_container import RCLONE_CONFIG, connect

    started = datetime.now(timezone.utc)
    on_box: dict[tuple[str, str], Path] = {}
    if max_age is not None:
        try:
            on_box = _on_box(paths)
        except OSError as e:   # the copy still runs; the run fails at the end
            max_age, refused = None, (f"off-site snapshots were not expired: the box's "
                                      f"snapshots cannot be listed: {e}")
    try:
        tools = connect(paths)
        tools.run(["rclone", "copy", tools.path(src), dest,
                   *includes(where),
                   "--immutable",
                   "--config", RCLONE_CONFIG])
    except SystemContainerError as e:
        failure = _failure_text(e)
        print(f"ERROR: rclone copy failed: {failure}", file=sys.stderr)
        log_error("backup", f"Backup sync to {dest} failed: {failure}", paths)
        if project_name is None:
            record_sync_run(paths, f"rclone copy to {dest} failed: {failure}")
            deliver(paths, notify)
        return 1

    record_synced(paths, [project_name] if project_name else deployed_projects(paths), started)
    log_operation("backup", f"Backup sync to {dest} completed", paths)
    print("Backup sync complete.")
    if max_age is not None:
        refused = _expire(paths, tools, remote, max_age, on_box)
    if project_name is None:
        if refused:
            print(f"ERROR: {refused}", file=sys.stderr)
            log_error("backup", refused, paths)
        record_sync_run(paths, f"The copy completed, but {refused}" if refused else None)
        deliver(paths, notify)
    return 1 if refused else 0


def _on_box(paths: BoxPaths) -> dict[tuple[str, str], Path]:
    """The snapshots on the box before the copy, which it copies. Raises
    OSError when projects/ or a project's backups/ cannot be listed."""
    return {(project, path.name): path for project in project_dir_names(paths)
            for _at, _kind, path in dated_snapshots(paths.project_backups(project), project)}


def _expire(paths: BoxPaths, tools: SystemTools, remote: str, max_age: timedelta,
            before: dict[tuple[str, str], Path]) -> str | None:
    """Expire off-site snapshots older than max_age (offsite_expiry). None
    when that went through or another run is doing it; else what went
    wrong, for the caller to report."""
    try:
        lock = LockFile(paths.backup_state / LOCK_NAME)
    except OSError as e:
        return f"off-site snapshots were not expired: the expiry lock cannot be opened: {e}"
    with lock:
        if not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            message = "Off-site expiry skipped: another backup-sync is expiring now"
            print(message + ".")
            log_operation("backup", message, paths)
            return None
        return _expire_locked(paths, tools, remote, max_age, before)


def _expire_locked(paths: BoxPaths, tools: SystemTools, remote: str, max_age: timedelta,
                   before: dict[tuple[str, str], Path]) -> str | None:
    on_box = {key for key, path in before.items() if os.path.lexists(path)}   # not pruned since
    try:
        listing = list_remote(tools, remote)
        check_complete(listing, on_box)   # before any project is judged deleted
        try:   # before projects/: a deletion landing between is unrecorded this run,
            deleted = recorded_deleted(paths)   # never a fresh record forgotten
        except OSError as e:
            raise ExpiryError(f"the record of deleted projects cannot be read: {e}") from e
        present = present_projects(paths.projects)
        try:
            holds = read_mirror(paths)
        except MirrorError as e:   # fail closed: nothing is deleted
            raise ExpiryError(f"which off-site snapshots a preservation hold keeps cannot "
                              f"be told, so nothing was deleted: {e}") from e
        todo = plan(listing, max_age, datetime.now(timezone.utc), on_box, present, deleted,
                    holds)
        _warn_kept(paths, todo)
        delete(tools, paths, remote, todo)
        for project in deleted:   # recorded deletions with nothing left to expire
            if project in present or not _left_after(listing, todo, project):
                forget_deleted(paths, project)
    except ExpiryError as e:
        return f"expiring old off-site snapshots failed: {e}"
    except OSError as e:
        return f"off-site snapshots were expired, but a deletion record was not removed: {e}"
    held = (f"; held: {todo.held_kept} snapshots kept ({', '.join(todo.held)})"
            if todo.held else "")
    message = (f"Expired {len(todo.delete)} off-site snapshot(s) older than {max_age.days} "
               f"days (deleted projects: {todo.gone} snapshots){held}")
    print(message + ".")
    log_operation("backup", message, paths, detail={
        "deleted": len(todo.delete), "deleted_projects": todo.gone,
        "lone_signatures": len(todo.lone_sigs)})
    return None


def _left_after(listing: Listing, todo: Plan, project: str) -> bool:
    doomed = {s.name for s in todo.delete if s.project == project}
    return any(s.name not in doomed for s in listing.snapshots.get(project, []))


def _warn_kept(paths: BoxPaths, todo: Plan) -> None:
    for project in todo.ahead:
        _warn(paths, project, f"Off-site snapshots of {project} were not expired: one is "
                              f"dated ahead of the clock, so the names do not say which "
                              f"are oldest")
    for project in todo.unrecorded:
        _warn(paths, project, f"Off-site project {project} has no local project and no "
                              f"recorded deletion: its newest snapshots are kept. The "
                              f"backup_remote path must be this box's own")


def _warn(paths: BoxPaths, project: str, message: str) -> None:
    print(f"WARN: {message}", file=sys.stderr)
    log_warning("backup", message, paths, project=project)


def cmd_backup_sync(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name
    parsed = parse_args("backup-sync", args, max_positional=1)
    project = None
    if parsed.positional:
        project = require_project_name("backup-sync", parsed.positional[0], paths=BoxPaths())
    paths = BoxPaths()
    sys.exit(run_backup_sync(paths, project))
