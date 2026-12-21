# SPDX-License-Identifier: Apache-2.0
"""Small records root's five-minute tick keeps for the API worker.

Root's health tick (check-all) reads what only root can read (systemd's
timer states, the kernel log, CrowdSec's database) and writes a summary,
root:root 0600, in state/. The worker reads it with root_health's trust
rules: a regular, singly linked file owned by root that group and other
cannot write (deploy can write state/, so it can remove a record, never
make one), and refuses one dated in the future. This module holds what the
records share: the bounded command runner, the write, the checked load and
the reason a view gives when a record cannot be used. firewall_drops.record
predates it and keeps its own.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.root_health import FUTURE_SLACK, STALE_AFTER, RecordUnusable, read_trusted
from boxmunge.traffic_shield import TOO_LARGE, UNEXPECTED, UNREADABLE

# Where root's tick looks for systemctl, journalctl and the like. Tests point it at nothing.
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
READ_LIMIT = 256 << 10


class SourceError(Exception):
    """A source could not be read: `reason` is stable, the message is the detail."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


class Unparseable(RecordUnusable):
    """Root's record, but not one this version reads."""


class FutureDated(RecordUnusable):
    """Root's record, dated in the future (a clock stepped back?)."""


def run(program: str, args: list[str], *, timeout: float, max_bytes: int,
        env: dict[str, str] | None = None, empty_ok: tuple[int, ...] = ()) -> str:
    """`program`'s stdout, at most `max_bytes` within `timeout` seconds.
    `env`: its whole environment (PATH is always this module's). `empty_ok`:
    non-zero exit codes that mean "nothing found" when both stdout and
    stderr are empty (journalctl --grep exits 1 when no line matches, but
    also, with a message, on a bad pattern or an unreadable journal); they give "".
    Raises SourceError: unreadable when it is missing, fails or times out,
    too large past `max_bytes`."""
    from boxmunge.bounded_run import OutputBudgetExceeded, OutputError, run_bounded
    binary = shutil.which(program, path=PATH)
    if binary is None:
        raise SourceError(UNREADABLE, f"{program} is not installed")
    shown = f"{program} {' '.join(args)}"
    try:
        result = run_bounded([binary, *args], timeout=timeout, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             keep=max_bytes, budget=max_bytes,
                             env=None if env is None else {**env, "PATH": PATH})
    except OutputBudgetExceeded as e:
        raise SourceError(TOO_LARGE, f"{shown} printed more than {max_bytes} bytes") from e
    except (OutputError, subprocess.TimeoutExpired, OSError) as e:
        raise SourceError(UNREADABLE, f"{shown}: {e}") from e
    if result.returncode in empty_ok and not (result.stdout or "").strip() and not (result.stderr or "").strip():
        return ""
    if result.returncode != 0:
        raise SourceError(UNREADABLE, f"{shown} exited {result.returncode}: "
                                      f"{(result.stderr or '').strip()[-300:]}")
    return result.stdout


def write(path: Path, doc: dict[str, Any]) -> None:
    atomic_write_bytes(path, (json.dumps(doc, separators=(",", ":")) + "\n").encode(),
                       mode=0o600, owner=(os.geteuid(), os.getegid()))


def stamp(value: Any) -> datetime:
    """An aware time from a record; ValueError for anything else."""
    if not isinstance(value, str):
        raise ValueError("a time is not text")
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError("a time has no time zone")
    return moment


def count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def load(path: Path, now: datetime, checked: Callable[[Any], dict[str, Any]]) -> dict[str, Any] | None:
    """The record at `path`, passed through `checked` (ValueError, KeyError
    or TypeError for another shape); None when there is none. Raises
    RecordUnusable for one root did not write alone, Unparseable for one
    that does not parse and FutureDated for one dated in the future."""
    data = read_trusted(path, READ_LIMIT)
    if data is None:
        return None
    try:
        doc = json.loads(data)
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        written = stamp(doc.get("written_at"))
        doc = checked(doc)
    except (ValueError, KeyError, TypeError) as e:
        raise Unparseable(f"{path} does not parse ({type(e).__name__}: {e})") from e
    if written - now > FUTURE_SLACK:
        raise FutureDated(f"{path} is dated {written.isoformat()}, in the future")
    return doc


def usable(path: Path, now: datetime, checked: Callable[[Any], dict[str, Any]], what: str,
           warn: Callable[[str, str], None], *, stale_after: timedelta = STALE_AFTER
           ) -> tuple[dict[str, Any] | None, str | None]:
    """(record, None) for a fresh record, else (record or None, the reason a
    view gives): `<what> not recorded yet`, `<what> record stale`, `<what>
    record not trusted`, `<what> record dated in the future`, or `unexpected
    source format`. A record that cannot be used is said to `warn` (the
    operational log, once a day)."""
    try:
        doc = load(path, now, checked)
    except RecordUnusable as e:
        warn(f"{what} record", str(e))
        reason = (f"{what} record dated in the future" if isinstance(e, FutureDated)
                  else UNEXPECTED if isinstance(e, Unparseable) else f"{what} record not trusted")
        return None, reason
    if doc is None:
        return None, f"{what} not recorded yet"
    if now - stamp(doc["written_at"]) > stale_after:
        return doc, f"{what} record stale"
    return doc, None
