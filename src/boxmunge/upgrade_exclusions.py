# SPDX-License-Identifier: Apache-2.0
"""The upgrade apply, per project, under that project's lock.

A held lock is waited for, up to BUSY_WAIT_SECONDS in all across the apply
(a short operation, a backup say, ends within it), and the checks below are
made under it. Excluded, and reported, rather than touched: a project with
an open install transaction (the core that finishes or abandons it migrates
what it keeps), one whose pause or quarantine record cannot be read (whether
it is meant to be offline cannot be told), and one whose lock stays held
through the wait and a retry at the end (it keeps its old configs and is
recorded as pending regeneration, regen_pending, until a deploy, resume or
recover regenerates them), and one whose stored manifest was written for a
newer boxmunge (a rolled-back box: this release must not half-read it, so its
site and containers stay as they are). Excluded projects do not fail the
upgrade.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Iterator

import sys
import time

from boxmunge import bind_sources
from boxmunge.commands.upgrade_offline import UnreadableRecord
from boxmunge.commands.upgrade_steps import (
    ManifestMigration, Regeneration, _links_into_repository, _migrated, _project_dirs,
    TooNewManifest, _regenerate_project, exclusion, install_exclusion_text,
    require_manifest,
)
from boxmunge.compose_guard import ComposeRefused, check_kept_files
from boxmunge.fileutil import LockError, project_lock_wait
from boxmunge.git_layout import alert_old_schema, alert_unlinked
from boxmunge.log import log_error, log_warning
from boxmunge.manifest import load_manifest, load_manifest_as_written, write_manifest
from boxmunge.migration import MigrationError
from boxmunge.notify import notify
from boxmunge import regen_pending
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.release_txn import InstallTxn

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

# How long the apply waits, in all, for projects whose lock is held.
BUSY_WAIT_SECONDS = 60


@dataclass
class Exclusions:
    """Projects the apply left exactly as they are."""
    install: dict[str, str] = field(default_factory=dict)   # name -> why
    busy: list[str] = field(default_factory=list)
    # name -> its pause or quarantine record that cannot be read, and the fix
    unreadable: dict[str, str] = field(default_factory=dict)
    # name -> why its manifest needs a newer boxmunge, and the fix
    newer: dict[str, str] = field(default_factory=dict)
    # Why the busy projects could not be recorded as pending regeneration.
    unrecorded: str | None = None

    def names(self) -> set[str]:
        return set(self.install) | set(self.busy) | set(self.unreadable) | set(self.newer)

    def left(self) -> dict[str, str]:
        """name -> why, for every project left as it is other than a busy one."""
        return {**self.install, **self.unreadable, **self.newer}

    def by_cause(self) -> dict[str, list[str]]:
        """The excluded names by why, for the upgrade's log entry."""
        return {"open_install": sorted(self.install), "busy": sorted(self.busy),
                "unreadable_record": sorted(self.unreadable),
                "newer_manifest": sorted(self.newer)}


def migrate_one(paths: BoxPaths, project_dir: Path) -> str | None:
    """One project's manifest at the current schema on disk: "written", or
    "in_memory" for a git project, whose link into its repository is never
    written (D19; its operator is alerted to update the repository's file),
    or None if it is already current. Caller holds the project lock."""
    name = project_dir.name
    manifest = load_manifest_as_written(require_manifest(project_dir))
    try:
        migrated = _migrated(project_dir, manifest)
    except MigrationError as e:
        log_error("upgrade", f"{e}. Original manifest left in place.", paths, project=name)
        raise
    if migrated is None:
        return None
    if _links_into_repository(project_dir):
        alert_old_schema(paths, name, manifest.get("schema_version"))
        return "in_memory"
    record = paths.project_bind_record(name)
    try:
        deployed = bind_sources.control_file_unchanged(project_dir, record, "manifest.yml")
    except bind_sources.BindSourceError:
        deployed = False  # the record step refuses the project, naming why
    write_manifest(project_dir / "manifest.yml", migrated)
    # Migrated from the manifest deployed, the new file is boxmunge's own
    # output; migrated from any other, the record step refuses it (D-02).
    if deployed:
        bind_sources.refresh_control_hash(project_dir, record, "manifest.yml")
    return "written"


def _apply_locked(paths: BoxPaths, project_dir: Path, migration: ManifestMigration,
                  regen: Regeneration) -> None:
    name = project_dir.name
    problem = alert_unlinked(paths, project_dir,
                             load_manifest_as_written(require_manifest(project_dir)))
    if problem:
        migration.unlinked[name] = problem
    try:  # before anything is migrated or regenerated from its files (D-02)
        check_kept_files(paths, name, component="upgrade")
    except ComposeRefused as e:
        regen.refused[name] = str(e)
        return
    done = migrate_one(paths, project_dir)
    if done == "written":
        migration.written.append(name)
    elif done == "in_memory":
        migration.in_memory.append(name)
    _regenerate_project(paths, name, load_manifest(project_dir / "manifest.yml"), regen)


class _WaitBudget:
    """BUSY_WAIT_SECONDS in all for the apply's busy projects: only the time
    spent waiting for a lock is counted, never the time spent applying."""

    def __init__(self) -> None:
        self.left = float(BUSY_WAIT_SECONDS)

    @contextmanager
    def lock(self, name: str, paths: BoxPaths) -> Iterator[None]:
        def waiting(holder: str | None) -> None:
            print(f"  {name} is busy (held by {holder or 'another operation'}); waiting up "
                  f"to {round(self.left)}s for it...", flush=True)
        asked = time.monotonic()
        with ExitStack() as held:
            try:
                held.enter_context(project_lock_wait(name, paths, timeout=self.left,
                                                     on_wait=waiting))
            finally:
                self.left = max(0.0, self.left - (time.monotonic() - asked))
            yield


def _apply_one(paths: BoxPaths, project_dir: Path, budget: _WaitBudget,
               migration: ManifestMigration, regen: Regeneration,
               excluded: Exclusions) -> LockError | None:
    """Apply one project under its lock; the LockError when it stays held."""
    name = project_dir.name
    try:
        with budget.lock(name, paths):
            why = exclusion(paths, name)
            if why is None:
                _apply_locked(paths, project_dir, migration, regen)
            elif isinstance(why, InstallTxn):
                excluded.install[name] = install_exclusion_text(paths, name, why)
            elif isinstance(why, UnreadableRecord):
                excluded.unreadable[name] = why.text
            elif isinstance(why, TooNewManifest):
                excluded.newer[name] = str(why)
            else:
                excluded.install[name] = str(why)
    except LockError as e:
        return e
    return None


def _record_pending(paths: BoxPaths, excluded: Exclusions) -> None:
    """Record the busy projects as pending regeneration (regen_pending). A
    record that cannot be written does not fail the apply; it is said."""
    try:
        regen_pending.record(paths, excluded.busy)
    except (regen_pending.RecordError, OSError) as e:
        excluded.unrecorded = f"{type(e).__name__}: {e}"
        log_error("upgrade", f"Could not record {', '.join(excluded.busy)} as pending "
                  f"regeneration in {paths.regen_pending}: {excluded.unrecorded}", paths)


def apply_projects(paths: BoxPaths) -> tuple[ManifestMigration, Regeneration, Exclusions]:
    """Migrate and regenerate every project that is not excluded. A project
    still busy after the wait is retried once at the end, with a further
    wait; one busy then too is recorded as pending regeneration. Raises
    (ManifestError, MigrationError, UpgradeGateError) where the upgrade
    cannot succeed; the shim then rolls back."""
    migration, regen, excluded = ManifestMigration(), Regeneration(), Exclusions()
    budget = _WaitBudget()
    busy = [d for d in list(_project_dirs(paths))
            if _apply_one(paths, d, budget, migration, regen, excluded) is not None]
    if busy:
        print(f"  Retrying the busy project(s) once more: "
              f"{', '.join(d.name for d in busy)}", flush=True)
        retry = _WaitBudget()
        held = {d.name: _apply_one(paths, d, retry, migration, regen, excluded) for d in busy}
        excluded.busy = [n for n, e in held.items() if e is not None]
        for name in excluded.busy:
            log_warning("upgrade", f"Skipped {name}: {held[name]} (after a retry). It keeps "
                        f"the configs an older release wrote, recorded as pending "
                        f"regeneration; `{redeploy_or_bare(paths, name)}` regenerates them",
                        paths, project=name)
    if excluded.busy:
        _record_pending(paths, excluded)
    for name, why in excluded.left().items():
        log_warning("upgrade", f"Left {name} as it is (not migrated, regenerated or "
                    f"restarted): {why}", paths, project=name)
    return migration, regen, excluded


def notify_exclusions(paths: BoxPaths, excluded: Exclusions) -> None:
    """One summary each for open installs, unreadable records, manifests
    that need a newer boxmunge and busy projects. Sent with no project lock held."""
    if excluded.install:
        lines = "\n".join(f"- {n}: {why}" for n, why in sorted(excluded.install.items()))
        _summary(paths, "upgrade: projects with an open install left as they are",
                 f"The upgrade did not migrate, regenerate or restart these projects:\n{lines}",
                 priority=1)
    if excluded.unreadable:
        lines = "\n".join(f"- {n}: {why}" for n, why in sorted(excluded.unreadable.items()))
        _summary(paths, "upgrade: projects whose pause or quarantine record cannot be read "
                 "left as they are",
                 f"The upgrade did not migrate, regenerate or restart these projects; their "
                 f"containers keep running as they are:\n{lines}", priority=1)
    if excluded.newer:
        lines = "\n".join(f"- {n}: {why}" for n, why in sorted(excluded.newer.items()))
        _summary(paths, "upgrade: projects whose manifest needs a newer boxmunge left as they are",
                 f"The upgrade did not migrate, regenerate or restart these projects; their "
                 f"site and containers stay as they are:\n{lines}", priority=1)
    if excluded.busy:
        _summary(paths, "upgrade: busy projects skipped, still on old generated config",
                 f"The upgrade skipped these busy projects (they stayed busy through the wait "
                 f"and a retry), so their generated config is still the old version; they "
                 f"keep running. When one is idle, run its command (its next deploy, resume "
                 f"or recover also regenerates it): {pending_text(paths, excluded)}",
                 priority=1)


def pending_text(paths: BoxPaths, excluded: Exclusions) -> str:
    """Each busy project with its fix, and whether it is recorded."""
    fixes = "; ".join(f"{n}: run `{redeploy_or_bare(paths, n)}`" for n in sorted(excluded.busy))
    if excluded.unrecorded is None:
        return (f"{fixes}. Boxmunge has noted that each still needs its config regenerated: "
                f"`health` warns until it is done, and the Docker patch waits for it if its generated config is older "
                f"than this release's rules need.")
    return (f"{fixes}. They could NOT be noted as still needing their config regenerated "
            f"({excluded.unrecorded}), so the Docker patch will not wait for them.")


def _summary(paths: BoxPaths, title: str, body: str, *, priority: int = 0) -> None:
    """notify, but an OSError (an unwritable state or log file on the way) is
    printed and logged instead: the projects were still left as they are."""
    try:
        notify(paths, title, body, component="upgrade", priority=priority)
    except OSError as e:
        message = f"Alert not sent ({title}): {type(e).__name__}: {e}. {body}"
        print(f"  WARNING: {message}", file=sys.stderr)
        log_error("upgrade", message, paths)
