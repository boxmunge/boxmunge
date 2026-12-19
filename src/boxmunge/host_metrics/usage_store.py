# SPDX-License-Identifier: Apache-2.0
"""The usage history on disk: state/usage-history.json (paths.usage_history).

The API worker (root) writes it 0600 as its own user, atomically and durably
(temp file, fsync, rename, directory fsync: fileutil.atomic_write_bytes),
every FLUSH_EVERY seconds while it records and once more on a clean stop.
Deploy can write state/, so a reader takes only a regular, singly linked
file owned by this process's user that group and other cannot write.

A file that cannot be used (unreadable, untrusted, too large, not JSON, not
a usage history) never stops the worker and is never silently dropped: it is
moved aside to `usage-history.json.corrupt-<unix time>`, the reason goes to
the operational log as an error, and the history starts afresh, its `since`
saying so to every reader.
"""
from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow

FLUSH_EVERY = 300.0
# About 50 bytes per project per bucket and 1008 buckets: 1 MiB for 20
# projects. Past this a file is refused on load and not written.
MAX_BYTES = 16 << 20


class UsageStore:
    def __init__(self, path: Path, *, report: Callable[[str], None],
                 wall: Callable[[], float] = time.time) -> None:
        self.path, self._report, self._wall = path, report, wall

    def load(self, parse: Callable[[Any], Any]) -> Any | None:
        """parse(the file's JSON), or None when there is no file or it was
        moved aside as unusable."""
        try:
            fd = open_regular_nofollow(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        except OSError as e:
            return self._set_aside(f"cannot be opened ({e})")
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022:
                return self._set_aside(f"is not this service's alone (owner uid {st.st_uid}, "
                                       f"mode {stat.S_IMODE(st.st_mode):04o})")
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            return self._set_aside(f"is larger than {MAX_BYTES} bytes")
        try:
            return parse(json.loads(data))
        except (ValueError, UnicodeDecodeError) as e:
            return self._set_aside(f"does not parse ({type(e).__name__}: {e})")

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
        aside = self.path.with_name(f"{self.path.name}.corrupt-{int(self._wall())}")
        try:
            os.rename(self.path, aside)
        except OSError as e:
            self._report(f"usage history {self.path} {problem}; moving it aside failed ({e}), "
                         f"so the next save replaces it; starting a fresh history")
            return None
        self._report(f"usage history {self.path} {problem}; moved it to {aside.name} "
                     f"and started a fresh history")
        return None
