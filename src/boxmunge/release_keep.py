# SPDX-License-Identifier: Apache-2.0
"""The previous release kept by an install transaction (release_txn).

The keep moves today's rollback target aside to ``previous.superseded``
instead of deleting it, so an abandoned install can put everything back;
closing the transaction discards it. previous.json written by the keep is
deterministic (its replaced_at is the transaction's started_at), so a
reader can tell the transaction's own writes from anyone else's.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.data_dirs import naming_set_aside, set_aside_announcer
from boxmunge.fileutil import (
    atomic_write_text, discard_dir, durable_rename, durable_rename_dir, durable_unlink, fsync_dir, sync_tree,
)
from boxmunge.fs_nofollow import (
    chown_open_tree_deploy, mkdir_p_deploy, read_text_nofollow, unlink_nofollow,
)
from boxmunge.fs_walk import open_dir_path
from boxmunge.release import (
    _ensure_record, copy_entry_into, live_code_entries, previous_meta_text,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths
    from boxmunge.release_txn import InstallTxn

SUPERSEDED = "previous.superseded"


def superseded_paths(paths: BoxPaths, project: str) -> tuple[Path, Path]:
    releases = paths.project_releases(project)
    return releases / SUPERSEDED, releases / f"{SUPERSEDED}.json"


def kept_previous_text(txn: InstallTxn) -> str:
    return previous_meta_text(txn.replaced_ref or "", txn.snapshot, txn.started_at, txn.ref)


def _names(paths: BoxPaths, project: str) -> tuple[Path, Path, Path, Path, Path]:
    releases = paths.project_releases(project)
    sup_dir, sup_meta = superseded_paths(paths, project)
    return (releases / "previous.building", releases / "previous",
            releases / "previous.json", sup_dir, sup_meta)


def keep_previous_release_txn(paths: BoxPaths, project: str, txn: InstallTxn,
                              release_tree: Path | None) -> None:
    """Copy the live release code to ``previous/``, moving today's previous
    release aside to ``previous.superseded`` (see the module docstring).

    The copy is synced before it is renamed into place. Raises OSError or
    ReleaseStateError; ``restore_superseded`` then puts everything back.
    """
    building, prev, prev_meta, sup_dir, sup_meta = _names(paths, project)
    project_dir = paths.project_dir(project)
    discard_dir(building)
    mkdir_p_deploy(building)
    # One descriptor for the copy and the chown: .releases swapped for a
    # link meanwhile leads nowhere.
    dest = open_dir_path(building)
    try:
        for entry in live_code_entries(project_dir, release_tree):
            copy_entry_into(entry, dest)
        chown_open_tree_deploy(dest, str(building))  # deploy discards or reinstates it later
    finally:
        os.close(dest)
    copies = _ensure_record(project_dir, release_tree,
                            set_aside_announcer(paths, project, "deploy"))
    with naming_set_aside(copies):
        sync_tree(building)
        if os.path.lexists(prev):
            durable_rename_dir(prev, sup_dir)
        if os.path.lexists(prev_meta):
            durable_rename(prev_meta, sup_meta)
        durable_rename_dir(building, prev)
        atomic_write_text(prev_meta, kept_previous_text(txn), mode=0o644)


def restore_superseded(paths: BoxPaths, project: str, txn: InstallTxn) -> None:
    """Undo a keep, whole or partial: the superseded previous release goes
    back to ``previous/``. Safe to run again."""
    building, prev, prev_meta, sup_dir, sup_meta = _names(paths, project)
    discard_dir(building)
    if os.path.lexists(sup_dir):
        discard_dir(prev)
        durable_rename_dir(sup_dir, prev)
    elif not txn.had_previous:
        discard_dir(prev)  # there was no previous/ before: only the keep made this one
    if os.path.lexists(sup_meta):
        unlink_nofollow(prev_meta, missing_ok=True)
        durable_rename(sup_meta, prev_meta)
    elif txn.previous_before is None:
        unlink_nofollow(prev_meta, missing_ok=True)
        fsync_dir(prev_meta.parent)


def rescue_superseded(paths: BoxPaths, project: str) -> None:
    """When previous/ (or previous.json) is gone but the superseded one is
    still there, put the superseded one back: dropping a record must never
    delete the last rollback target. Needs no transaction record."""
    _building, prev, prev_meta, sup_dir, sup_meta = _names(paths, project)
    if os.path.lexists(sup_dir) and not os.path.lexists(prev):
        durable_rename_dir(sup_dir, prev)
    if os.path.lexists(sup_meta) and not os.path.lexists(prev_meta):
        durable_rename(sup_meta, prev_meta)


def discard_superseded(paths: BoxPaths, project: str) -> None:
    sup_dir, sup_meta = superseded_paths(paths, project)
    discard_dir(sup_dir)
    if os.path.lexists(sup_meta):
        durable_unlink(sup_meta)


def ensure_kept_pairing(paths: BoxPaths, project: str, txn: InstallTxn) -> None:
    """previous.json pairs the kept release with ``txn``'s snapshot.

    The keep writes it so; a fix-forward that takes over a kept (or a
    rollback's) previous release rewrites it after recording itself, and
    a crash between the two is repaired here, by the next core that reads
    the open install, before anything uses the rollback target.
    """
    if (txn.source == "rollback" or txn.replaced_ref is None or txn.abandoning
            or not txn.reached("previous_kept")):
        return
    _building, prev, prev_meta, _sup_dir, _sup_meta = _names(paths, project)
    text = kept_previous_text(txn)
    if not prev.is_dir() or _reads_as(prev_meta, text):
        return
    atomic_write_text(prev_meta, text, mode=0o644)


def _reads_as(path: Path, text: str) -> bool:
    """Whether the plain file at `path` holds `text`. Anything else there
    (missing, a link, a FIFO, unreadable) does not, and ensure_kept_pairing
    replaces it: writing the pairing is its job."""
    try:
        return read_text_nofollow(path) == text
    except (OSError, UnicodeDecodeError):
        return False
