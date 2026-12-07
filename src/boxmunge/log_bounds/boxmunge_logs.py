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

import os
import stat
from datetime import datetime, time, timedelta, timezone

from boxmunge.log_bounds import files
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.plan import Remove, SourcePlan
from boxmunge.log_rotation import _archives, first_entry_day
from boxmunge.paths import BoxPaths

SOURCE = "boxmunge.log"
_EARLIEST_ZONE = timezone(timedelta(hours=14))


def day_starts(day) -> float:
    return datetime.combine(day, time(0), _EARLIEST_ZONE).timestamp()


def plan(paths: BoxPaths, horizon: Horizon | None) -> SourcePlan:
    out = SourcePlan(SOURCE)
    if horizon is None or not paths.logs.is_dir():
        return out
    candidates = [(day, path.name, None) for day, path in _archives(paths.log_file)]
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
        if day_starts(day) >= horizon.cutoff:
            continue
        try:
            st = os.stat(paths.logs / name, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode):
            out.problems.append(f"{paths.logs / name} is not a regular file; left in place")
            continue
        out.actions.append(Remove(paths.logs, name, files.ident_of(st), day_starts(day),
                                  max(st.st_mtime, day_starts(day)), st.st_size, rotated_from))
    return out
