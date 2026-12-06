# SPDX-License-Identifier: Apache-2.0
"""The record of the Docker patch runs (docker_patch), in root-only upgrade-root/.

It decides what a run does: whether tonight's run is done, the versions an
interrupted run started from (what a rollback goes back to), and the alerts
already sent. So it is root's alone, beside the run's lock, never in the
deploy-writable state/ tree, where a project's hook could plant downgrade
targets or mark a night done. Read without following a link; written
atomically, 0600, root's.

Fields: night (the window's date), result (patched, nothing, deferred,
failed, rolled_back, held, running), detail, at, in_progress, started (when
the run still in progress began), changes
({package: [from, to]}), since (the first night recorded), last_success (the
last night that ended patched or up to date), majors_alerted ({package:
version}), hold_noted_at, regen_alerted (the night a deferral for a
project pending regeneration was alerted: regen_pending).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from boxmunge.paths import BoxPaths
from boxmunge.root_record import RecordError, read_json, write_json

__all__ = ["RecordError", "SUCCESS", "note", "read_record", "record", "write_record"]

SUCCESS = ("patched", "nothing")
_WHAT = "the Docker patch record"


def read_record(paths: BoxPaths) -> dict[str, Any]:
    """The record; {} when there is none yet. Raises RecordError."""
    return read_json(paths, paths.docker_patch_state, _WHAT)


def write_record(paths: BoxPaths, doc: dict[str, Any]) -> None:
    write_json(paths, paths.docker_patch_state, doc, _WHAT)


def record(paths: BoxPaths, night: str, result: str, detail: str, *,
           changes: dict[str, tuple[str, str]] | None = None, in_progress: bool = False,
           carry: bool = False) -> None:
    """Record a run's outcome. `carry`: the run did not touch the packages
    (deferred, or refused before installing), so an interrupted run's
    in-progress mark and starting versions stand for the next tick."""
    previous = read_record(paths)
    if carry and previous.get("in_progress"):
        in_progress, changes = True, {k: tuple(v) for k, v in previous["changes"].items()}
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    started = previous.get("started", now) if previous.get("in_progress") else now
    write_record(paths, {
        **{k: previous[k] for k in ("majors_alerted", "hold_noted_at", "regen_alerted")
           if k in previous},
        "night": night, "result": result, "detail": detail, "in_progress": in_progress,
        "at": now, **({"started": started} if in_progress else {}),
        "changes": {k: list(v) for k, v in (changes or {}).items()},
        "since": previous.get("since", night),
        "last_success": night if result in SUCCESS else previous.get("last_success")})


def note(paths: BoxPaths, **fields: Any) -> None:
    """Update fields of the record that say what was already told."""
    write_record(paths, {**read_record(paths), **fields})
