# SPDX-License-Identifier: Apache-2.0
"""Failed passkey sign-ins of the last 24 h, from the API's audit log.

A failed sign-in is an audit entry with action ui.login_complete and outcome
failed (what /v1/security/signins pages through). The log is tailed: each
pass reads only what was appended since the last, on the same inode; a new
inode (audit_rotate) or a shorter file starts again. A fresh start reads at
most the last FIRST_PASS bytes, so `since` says from when the count is whole.
"""
from __future__ import annotations

import json
import os
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

from boxmunge.traffic_shield import UNEXPECTED, UNREADABLE, Missing

DAY = 86400
FIRST_PASS = 8 << 20
PASS_LIMIT = 32 << 20
MAX_LINE = 256 * 1024
MAX_KEPT = 100_000


def _when(entry: dict[str, Any]) -> float | None:
    ts = entry.get("ts")
    if not isinstance(ts, str):
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class PasskeyFailures:
    def __init__(self, log: Path) -> None:
        self._log = log
        self._file: tuple[int, int] | None = None
        self._offset = 0
        self._failures: deque[float] = deque(maxlen=MAX_KEPT)
        self._since: float | None = None

    def read(self, now: float) -> dict[str, Any] | Missing:
        """{"count": failures in the 24 h before *now*, "since": Unix time
        from which the count is whole}, or a Missing."""
        try:
            self._advance(now)
        except OSError as e:
            return Missing(UNREADABLE, f"{self._log}: {e}")
        except ValueError as e:
            return Missing(UNEXPECTED, f"{self._log}: {e}")
        while self._failures and self._failures[0] <= now - DAY:
            self._failures.popleft()
        return {"count": len(self._failures), "since": max(now - DAY, self._since or now)}

    def _advance(self, now: float) -> None:
        from boxmunge.fs_nofollow import open_regular_nofollow
        fd = open_regular_nofollow(self._log, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if self._file != (st.st_dev, st.st_ino) or st.st_size < self._offset:
                # A first open, or a skipped stretch: whole from the first entry read.
                # A rotation seen while running keeps `since`: the old file was read.
                first_open = self._file is None
                self._file, self._offset = (st.st_dev, st.st_ino), 0
                if st.st_size > FIRST_PASS:
                    stream.seek(st.st_size - FIRST_PASS)
                    self._offset = st.st_size - FIRST_PASS + len(stream.readline(MAX_LINE + 1))
                    first_open = True
                if first_open:
                    self._since = None
            stream.seek(self._offset)
            read = 0
            while read < PASS_LIMIT:
                raw = stream.readline(MAX_LINE + 1)
                if len(raw) > MAX_LINE:
                    raise ValueError(f"an audit entry exceeds {MAX_LINE} bytes")
                if not raw.endswith(b"\n"):
                    break   # an append in progress: next pass
                read += len(raw)
                self._offset += len(raw)
                if self._since is not None and b"ui.login_complete" not in raw:
                    continue
                entry = json.loads(raw)
                if not isinstance(entry, dict):
                    raise ValueError("an audit entry that is not an object")
                when = _when(entry)
                if self._since is None:
                    self._since = when if when is not None else now
                if (entry.get("action") == "ui.login_complete" and entry.get("outcome") == "failed"
                        and when is not None and when > now - DAY):
                    self._failures.append(when)
            if self._since is None:
                self._since = now   # an empty log: whole from now on
