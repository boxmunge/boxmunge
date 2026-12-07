# SPDX-License-Identifier: Apache-2.0
"""boxmunge.log's daily archives (log_rotation), which can name visitors
(`unban` logs the address it lifts).

An archive is named for the day of its first entry. That day is read as
starting at its earliest anywhere (00:00 at UTC+14), since archives an older
handler wrote were named by the box's local date, and the archive is removed
once that start is older than the cutoff. The active file holds one UTC day;
apply.run writes its own log line before this runs, which archives an active
file left from an earlier day. The per-process 90-archive cap stays.
audit.jsonl keeps its own policy (12 monthly archives): it holds operators'
actions, not visitors.
"""
from __future__ import annotations

from datetime import datetime, time, timedelta, timezone

from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.log_bounds.base import BoundsError, Report
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_rotation import _archives
from boxmunge.paths import BoxPaths

SOURCE = "boxmunge.log"
_EARLIEST_ZONE = timezone(timedelta(hours=14))


def day_starts(day) -> float:
    return datetime.combine(day, time(0), _EARLIEST_ZONE).timestamp()


def apply(paths: BoxPaths, horizon: Horizon | None, report: Report) -> None:
    if horizon is None or not paths.logs.is_dir():
        return
    removed = 0
    for day, path in _archives(paths.log_file):
        if day_starts(day) >= horizon.cutoff:
            break
        try:
            unlink_nofollow(path, missing_ok=True)
        except OSError as e:
            raise BoundsError(f"cannot remove {path}: {e}") from e
        removed += 1
    if removed:
        report.did(SOURCE, f"removed {removed} daily archive(s) older than "
                           f"{horizon.days - 1} day(s)")
