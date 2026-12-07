# SPDX-License-Identifier: Apache-2.0
"""The rows every collector returns, and the time parsing they share."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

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
    partial: str = ""                # set when `oldest` covers only some of the source
    kept: bool = False               # when set, only `judged` counts: the rest is kept
    notes: tuple[str, ...] = ()

    @property
    def target(self) -> str:
        return describe_age(self.max_age)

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
