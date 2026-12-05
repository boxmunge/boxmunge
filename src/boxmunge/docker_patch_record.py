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
version}), hold_noted_at.
"""
from __future__ import annotations

import errno
import json
import os
import stat
from datetime import datetime
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import BoxPaths

SUCCESS = ("patched", "nothing")


class RecordError(Exception):
    """The record or its directory cannot be trusted or read."""


def _dir_ok(paths: BoxPaths, *, create: bool) -> bool:
    d = paths.upgrade_root
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        if not create:
            return False
        os.mkdir(d, 0o700)
        st = os.lstat(d)
    if stat.S_ISDIR(st.st_mode) and st.st_uid != os.geteuid() and os.geteuid() != 0:
        raise PermissionError(errno.EACCES, f"{d} is root's alone: the Docker patch record "
                              f"is read as root (sudo boxmunge-server ...)")
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) & 0o077):
        raise RecordError(f"{d} must be a directory owned by uid {os.geteuid()} with mode "
                          f"0700; it is not, so the Docker patch record there cannot be "
                          f"trusted")
    return True


def read_record(paths: BoxPaths) -> dict[str, Any]:
    """The record; {} when there is none yet. Raises RecordError."""
    try:
        if not _dir_ok(paths, create=False):
            return {}
        text = read_text_nofollow_or_none(paths.docker_patch_state)
    except PermissionError:
        raise
    except (OSError, UnicodeDecodeError) as e:
        raise RecordError(f"cannot read {paths.docker_patch_state}: {e}") from e
    if text is None:
        return {}
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise RecordError(f"{paths.docker_patch_state} is not JSON: {e}") from e
    if not isinstance(doc, dict):
        raise RecordError(f"{paths.docker_patch_state} is not a JSON object")
    return doc


def write_record(paths: BoxPaths, doc: dict[str, Any]) -> None:
    _dir_ok(paths, create=True)
    atomic_write_bytes(paths.docker_patch_state,
                       (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode(),
                       mode=0o600, owner=(os.geteuid(), os.getegid()))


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
        **{k: previous[k] for k in ("majors_alerted", "hold_noted_at") if k in previous},
        "night": night, "result": result, "detail": detail, "in_progress": in_progress,
        "at": now, **({"started": started} if in_progress else {}),
        "changes": {k: list(v) for k, v in (changes or {}).items()},
        "since": previous.get("since", night),
        "last_success": night if result in SUCCESS else previous.get("last_success")})


def note(paths: BoxPaths, **fields: Any) -> None:
    """Update fields of the record that say what was already told."""
    write_record(paths, {**read_record(paths), **fields})
