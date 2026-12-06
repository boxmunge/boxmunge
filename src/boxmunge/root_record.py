# SPDX-License-Identifier: Apache-2.0
"""JSON records root keeps in upgrade-root/, the directory that is root's alone.

A record there decides what a root job does (docker_patch_record,
regen_pending), so it never sits in the deploy-writable state/ tree, where a
project's hook could plant or clear one. Read without following a link;
written atomically, 0600, root's. `what` names the record in every refusal.
"""
from __future__ import annotations

import errno
import json
import os
import stat
from pathlib import Path
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import BoxPaths


class RecordError(Exception):
    """The record or its directory cannot be trusted or read."""


def dir_ok(paths: BoxPaths, *, create: bool, what: str) -> bool:
    """Whether upgrade-root/ is there (made 0700 when `create`). Raises
    PermissionError for a caller that is neither root nor its owner, and
    RecordError for a directory that cannot be trusted."""
    d = paths.upgrade_root
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        if not create:
            return False
        os.mkdir(d, 0o700)
        st = os.lstat(d)
    if stat.S_ISDIR(st.st_mode) and st.st_uid != os.geteuid() and os.geteuid() != 0:
        raise PermissionError(errno.EACCES, f"{d} is root's alone: {what} is read as root "
                              f"(sudo boxmunge-server ...)")
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) & 0o077):
        raise RecordError(f"{d} must be a directory owned by uid {os.geteuid()} with mode "
                          f"0700; it is not, so {what} there cannot be trusted")
    return True


def read_json(paths: BoxPaths, path: Path, what: str) -> dict[str, Any]:
    """The record at `path`; {} when there is none yet. Raises RecordError,
    or PermissionError (see dir_ok)."""
    try:
        if not dir_ok(paths, create=False, what=what):
            return {}
        text = read_text_nofollow_or_none(path)
    except PermissionError:
        raise
    except (OSError, UnicodeDecodeError) as e:
        raise RecordError(f"cannot read {path}: {e}") from e
    if text is None:
        return {}
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise RecordError(f"{path} is not JSON: {e}") from e
    if not isinstance(doc, dict):
        raise RecordError(f"{path} is not a JSON object")
    return doc


def write_json(paths: BoxPaths, path: Path, doc: dict[str, Any], what: str) -> None:
    dir_ok(paths, create=True, what=what)
    atomic_write_bytes(path, (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode(),
                       mode=0o600, owner=(os.geteuid(), os.getegid()))
