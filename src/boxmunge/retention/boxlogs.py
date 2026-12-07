# SPDX-License-Identifier: Apache-2.0
"""boxmunge's own operational log (logs/boxmunge.log and its daily archives)."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta, timezone

from boxmunge.log_rotation import ARCHIVE_DAYS, log_files
from boxmunge.log_bounds.boxmunge_logs import day_ends
from boxmunge.paths import BoxPaths
from boxmunge.retention.head import HeadError, first_live_line, line_time
from boxmunge.retention.rows import OWNER_BOXMUNGE, Row

_ARCHIVE_DAY = re.compile(r"boxmunge\.log\.(\d{4}-\d{2}-\d{2})")


def collect(paths: BoxPaths, max_age: timedelta | None) -> Row:
    source = "boxmunge.log (operator actions)"
    bound = (f"age: removed whole by retention-apply, a daily archive at a time"
             if max_age else f"count: {ARCHIVE_DAYS} daily archives")
    try:
        for path in log_files(paths.log_file):   # oldest first
            line = first_live_line(path)
            if line is not None:
                at = line_time(line, "ts", path.name)
                day = _ARCHIVE_DAY.fullmatch(path.name)
                day_of = date.fromisoformat(day[1]) if day else at.date()
                return Row(source, OWNER_BOXMUNGE, bound, max_age, at, whole_files=True,
                           file_newest=datetime.fromtimestamp(day_ends(day_of), timezone.utc))
    except (HeadError, OSError, ValueError) as e:
        return Row(source, OWNER_BOXMUNGE, bound, max_age, None, str(e))
    return Row(source, OWNER_BOXMUNGE, bound, max_age, None, "no entries")
