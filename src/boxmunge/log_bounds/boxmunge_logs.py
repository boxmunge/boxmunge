# SPDX-License-Identifier: Apache-2.0
"""boxmunge.log's daily archives (log_rotation), which can name visitors
(`unban` logs the address it lifts).

An archive is named for the day of its entries. Archives an older handler
wrote were named by the box's local date, so the day is read at its widest:
from 00:00 at UTC+14 to 24:00 at UTC-12 (noon UTC the next day), and judged
by horizon.goes on those two times. The active file holds one UTC day;
apply.run writes its own log line before this runs, which archives an active
file left from an earlier day. The per-process 90-archive cap stays.
audit.jsonl keeps its own policy (12 monthly archives): it holds operators'
actions, not visitors.
"""
from __future__ import annotations

import os
import re
import stat
from datetime import datetime, time, timedelta, timezone

from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.plan import SourcePlan
from boxmunge.log_rotation import _archives, first_entry_day
from boxmunge.paths import BoxPaths

SOURCE = "boxmunge.log"
_LOOKALIKE = re.compile(r"boxmunge\.log\.\d{4}-\d{2}-\d{2}")
_EARLIEST_ZONE = timezone(timedelta(hours=14))


def day_starts(day) -> float:
    return datetime.combine(day, time(0), _EARLIEST_ZONE).timestamp()


def day_ends(day) -> float:
    """The latest its entries can be: the day's end at UTC-12."""
    return day_starts(day) + timedelta(days=1, hours=26).total_seconds()


def plan(paths: BoxPaths, horizon: Horizon | None) -> SourcePlan:
    out = SourcePlan(SOURCE)
    if horizon is None or not paths.logs.is_dir():
        return out
    candidates = [(day, path.name, None) for day, path in _archives(paths.log_file)]
    valid = {name for _day, name, _r in candidates}
    for name in sorted(os.listdir(paths.logs)):
        if _LOOKALIKE.fullmatch(name) and name not in valid:
            out.notes.append(f"{paths.logs / name} is named like an archive but its date is "
                             f"not a valid date: ignored; remove it by hand if it is not wanted")
    try:
        active_day = first_entry_day(paths.log_file)
    except FileNotFoundError:
        active_day = None
    except (OSError, ValueError) as e:
        out.problems.append(f"{paths.log_file}: {e}")
        active_day = None
    if active_day is not None and active_day < horizon.now.date():
        # The run's own first log line archives it before anything is removed.
        candidates.append((active_day, paths.log_file.name, paths.log_file.name))
    for day, name, rotated_from in candidates:
        try:
            st = os.stat(paths.logs / name, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode):
            # logs/ is deploy-writable: never followed nor removed, and not a daily failure.
            kind = ("a link" if stat.S_ISLNK(st.st_mode) else "a FIFO" if stat.S_ISFIFO(st.st_mode)
                    else "a device" if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode)
                    else "not a regular file")
            out.notes.append(f"{paths.logs / name} is not a regular file ({kind}); "
                             f"left in place")
            continue
        if day_starts(day) > horizon.now.timestamp():
            out.notes.append(f"{paths.logs / name} is dated in the future: no age bound "
                             f"removes it; remove it by hand if it is not wanted")
            continue
        out.judge(horizon, paths.logs, name, st, day_starts(day), day_ends(day),
                  rotated_from=rotated_from)
    return out
