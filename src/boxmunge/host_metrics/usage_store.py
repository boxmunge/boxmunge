# SPDX-License-Identifier: Apache-2.0
"""The usage history on disk: state/usage-history.json (paths.usage_history).

The API worker (root) writes it 0600 as its own user, atomically and durably
(temp file, fsync, rename, directory fsync: fileutil.atomic_write_bytes),
every FLUSH_EVERY seconds while it records and once more on a clean stop; an
unclean stop loses at most the last FLUSH_EVERY seconds. Deploy can write
state/, so it is read only as a regular, singly linked file owned by root or
the reader that group and other cannot write.

Only the recorder may act on a file it cannot use (load): it moves it aside
to `usage-history.json.corrupt-<unix time>-<random>`, logs the reason as an
error and starts afresh, its `since` saying so. Any other process only reads
(read), and a file it cannot use is UsageUnreadable, never an empty history.
"""
from __future__ import annotations

import errno
import json
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_tree import rename_nofollow

FLUSH_EVERY = 300.0
# About 50 bytes per project per bucket and 1008 buckets: 1 MiB for 20
# projects. Past this a file is refused on load and not written.
MAX_BYTES = 16 << 20

Version = tuple[int, int, int]   # inode, mtime ns, size


class UsageBusy(Exception):
    """The file was being replaced as it was opened; nothing is wrong with it. Read again."""


class UsageUnreadable(Exception):
    """The file is there but cannot be used; the message says why (with its path)."""


class UsageStore:
    def __init__(self, path: Path, *, report: Callable[[str], None],
                 wall: Callable[[], float] = time.time) -> None:
        self.path, self._report, self._wall = path, report, wall

    def version(self) -> Version | None:
        """What changes whenever the file is replaced or rewritten; None
        when there is none. One lstat, cheap enough for every read; it only
        decides whether to read again, which read() does no-follow."""
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return None
        return st.st_ino, st.st_mtime_ns, st.st_size

    def read(self, parse: Callable[[Any], Any]) -> Any | None:
        """parse(the file's JSON), or None when there is no file. Raises
        UsageUnreadable for a file that cannot be used, UsageBusy when it was
        being replaced as it opened (not its fault: never set aside). Changes nothing."""
        try:
            fd = open_regular_nofollow(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno == errno.EAGAIN:
                raise UsageBusy(f"{self.path} was being replaced as it was opened") from e
            raise UsageUnreadable(f"{self.path} cannot be opened ({e})") from e
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if st.st_uid not in (0, os.geteuid()) or stat.S_IMODE(st.st_mode) & 0o022:
                raise UsageUnreadable(f"{self.path} is not trusted (owner uid {st.st_uid}, "
                                      f"mode {stat.S_IMODE(st.st_mode):04o})")
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise UsageUnreadable(f"{self.path} is larger than {MAX_BYTES} bytes")
        try:
            return parse(json.loads(data))
        except (ValueError, RecursionError) as e:   # RecursionError: deeply nested JSON
            raise UsageUnreadable(f"{self.path} does not parse ({type(e).__name__}: {e})") from e

    def load(self, parse: Callable[[Any], Any]) -> Any | None:
        """read(), for the recorder alone: an unusable file is moved aside and
        logged, and None returned so the history starts afresh. A file being
        replaced as it opened (a restart overlap) is read once more; still busy,
        UsageBusy is raised and nothing is set aside."""
        try:
            try:
                return self.read(parse)
            except UsageBusy:
                return self.read(parse)
        except UsageUnreadable as e:
            self._set_aside(str(e))
            return None

    def save(self, doc: dict[str, Any]) -> bool:
        """Write *doc*; False, with the reason logged, when it could not be."""
        data = (json.dumps(doc, separators=(",", ":")) + "\n").encode()
        if len(data) > MAX_BYTES:
            self._report(f"usage history not saved: {len(data)} bytes is over the {MAX_BYTES} byte limit")
            return False
        try:
            atomic_write_bytes(self.path, data, mode=0o600, owner=(os.geteuid(), os.getegid()))
        except OSError as e:
            self._report(f"usage history not saved to {self.path}: {e}")
            return False
        return True

    def _set_aside(self, problem: str) -> None:
        aside = self.path.with_name(f"{self.path.name}.corrupt-{int(self._wall())}-{os.urandom(4).hex()}")
        try:
            rename_nofollow(self.path, aside)   # beneath a descriptor of state/: no link followed
        except OSError as e:
            self._report(f"usage history: {problem}; moving it aside failed ({e}), "
                         f"so the next save replaces it; starting a fresh history")
            return
        self._report(f"usage history: {problem}; moved it to {aside.name} and started a fresh history")
