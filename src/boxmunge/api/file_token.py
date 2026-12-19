# SPDX-License-Identifier: Apache-2.0
"""Reuse a loaded access document while the files it came from are unchanged.

Permission checks re-read the plugin policy, consent, root flags and grant
files on every call; an event stream makes that call for every app event and
metrics sample. A FileMemo keeps a loader's last result behind a token of
every input path: lstat's device, inode, mode, owner, group, link count,
size, mtime and ctime. Any edit, rename, chmod or chown changes a token, so
a revocation takes effect on the next call exactly as before; nothing is
reused by age, and an input changed in the last RACY_NS is never kept (the
next call loads again). Fail-closed: a path whose lstat fails (other than being
absent, which loaders read as "no document") makes no token, and the loader
runs. Errors are never kept. A result is kept only when the tokens before
and after the load agree, so a file changed mid-load is read again next time.
Per process; keys carry the box root and owner, so callers never share.
"""
from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, TypeVar

T = TypeVar("T")
_ABSENT = ("absent",)


def path_token(path: Path) -> tuple[Any, ...] | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _ABSENT
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


# A file changed within this many ns of now could change again within the
# filesystem's timestamp granularity without moving its token: not kept.
RACY_NS = 2_000_000_000


def _now_ns() -> int:
    return time.time_ns()


def _racy(parts: tuple[Any, ...]) -> bool:
    newest = max((max(part[7], part[8]) for part in parts if part is not _ABSENT), default=0)
    return newest > _now_ns() - RACY_NS


def token(paths: Iterable[Path]) -> tuple[Any, ...] | None:
    parts = []
    for path in paths:
        part = path_token(path)
        if part is None:
            return None
        parts.append(part)
    return tuple(parts)


class FileMemo:
    def __init__(self, limit: int = 512) -> None:
        self._values: OrderedDict[Any, tuple[tuple[Any, ...], Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._limit = limit
        self.loads = 0

    def get(self, key: Any, inputs: list[Path], load: Callable[[], T],
            copy: Callable[[T], T] | None = None) -> T:
        """*load*'s result, reused while *inputs* are unchanged. A result
        holding anything mutable passes *copy* (e.g. copy.deepcopy): every
        caller then gets its own; the others are immutable throughout."""
        give = copy or (lambda value: value)
        before = token(inputs)
        if before is not None:
            with self._lock:
                hit = self._values.get(key)
                if hit is not None and hit[0] == before:
                    self._values.move_to_end(key)
                    return give(hit[1])
        value = load()
        self.loads += 1
        if before is not None and token(inputs) == before and not _racy(before):
            with self._lock:
                self._values[key] = (before, value)
                self._values.move_to_end(key)
                while len(self._values) > self._limit:
                    self._values.popitem(last=False)
        return give(value)

    def clear(self) -> None:
        with self._lock:
            self._values.clear()


ACCESS = FileMemo()
