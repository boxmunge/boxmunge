# SPDX-License-Identifier: Apache-2.0
"""The rows every collector returns, and the time parsing they share."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from boxmunge.log_bounds.horizon import Horizon

UNSET_TARGET = "unset: no age limit"
OWNER_BOXMUNGE = "boxmunge"
OWNER_DEBIAN = "Debian default"
OWNER_PROJECT = "project / boxmunge default"

_FRACTION = re.compile(r"(\.\d{6})\d+")


def parse_time(text: str) -> datetime:
    """A UTC-aware time from ISO 8601 or SQL text ('T' or a space, 'Z' or an
    offset, up to nanoseconds). Raises ValueError for anything else,
    including a time without a zone: that would be a guess."""
    if not isinstance(text, str):
        raise ValueError(f"time is {type(text).__name__}, not text")
    value = datetime.fromisoformat(_FRACTION.sub(r"\1", text.strip()).replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError(f"time {text!r} has no time zone")
    try:
        return value.astimezone(timezone.utc)
    except OverflowError as e:   # 0001-01-01 or 9999-12-31 with an offset
        raise ValueError(f"time {text!r} is out of range") from e


def _span(delta: timedelta) -> str:
    return f"{delta.days} d" if delta.days else "less than a day"


def describe_age(max_age: timedelta | None) -> str:
    if max_age is None:
        return UNSET_TARGET
    return f"{max_age.days}d"


@dataclass(frozen=True)
class Row:
    """One source. `oldest` is None when it could not be measured, and then
    `oldest_note` says why (no entries, or the read that failed): a row never
    guesses. `bound` is what is configured now, or 'unreadable: why'."""
    source: str
    owner: str
    bound: str
    max_age: timedelta | None
    oldest: datetime | None
    oldest_note: str = ""
    newest: datetime | None = None
    judged: datetime | None = None   # what is compared with max_age, if not `oldest`
    whole_files: bool = False        # bounded by removing whole files (retention-apply)
    file_newest: datetime | None = None   # latest line in the file holding `oldest`, if known
    partial: str = ""                # set when `oldest` covers only some of the source
    kept: bool = False               # when set, only `judged` counts: the rest is kept
    notes: tuple[str, ...] = ()

    @property
    def target(self) -> str:
        return describe_age(self.max_age)

    @property
    def removable_on(self) -> datetime | None:
        """When retention-apply removes the file holding the oldest line: once
        its newest line is past max_age minus a day (log_bounds.horizon)."""
        if self.max_age is None or self.file_newest is None:
            return None
        return datetime.fromtimestamp(
            Horizon(self.max_age, self.file_newest).removable_on(self.file_newest.timestamp()),
            timezone.utc)

    def status(self, now: datetime) -> str:
        """'' within the limit; for a source bounded by whole files, why lines past it
        are still there (kept, and until when); else EXCEEDS."""
        over = self.exceeds_by(now)
        if over is None:
            return ""
        if not self.whole_files:
            return f"EXCEEDS max_age by {_span(over)}"
        due = self.removable_on
        if due is not None and due <= now:
            return (f"EXCEEDS max_age by {_span(over)}: its file is removable now; the next "
                    f"retention-apply run removes it")
        when = f"removable on {due:%Y-%m-%d}" if due else \
            "removed once its newest line passes the limit"
        return (f"kept: holds lines older than the limit; {when}, or now with "
                f"retention-apply --purge-now")

    def exceeds_by(self, now: datetime) -> timedelta | None:
        """How far the oldest line is past the box setting, or None."""
        at = self.judged if self.kept else self.oldest
        if at is None or self.max_age is None:
            return None
        over = now - at - self.max_age
        return over if over > timedelta(0) else None


@dataclass(frozen=True)
class Report:
    now: datetime
    log_max_age: timedelta | None
    rows: tuple[Row, ...]
    holds: str
    not_measured: tuple[str, ...]
