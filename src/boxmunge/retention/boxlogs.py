# SPDX-License-Identifier: Apache-2.0
"""boxmunge's own operational log (logs/boxmunge.log and its daily archives)."""
from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from boxmunge.log_rotation import ARCHIVE_DAYS, log_files
from boxmunge.paths import BoxPaths
from boxmunge.retention.head import HeadError, first_live_line, line_time
from boxmunge.retention.rows import OWNER_BOXMUNGE, Row


def collect(paths: BoxPaths, max_age: timedelta | None) -> Row:
    source, bound = "boxmunge.log (operator actions)", f"count: {ARCHIVE_DAYS} daily archives"
    try:
        for path in log_files(paths.log_file):   # oldest first
            line = first_live_line(path)
            if line is not None:
                return Row(source, OWNER_BOXMUNGE, bound, max_age, line_time(line, "ts", path.name))
    except (HeadError, OSError) as e:
        return Row(source, OWNER_BOXMUNGE, bound, max_age, None, str(e))
    return Row(source, OWNER_BOXMUNGE, bound, max_age, None, "no entries")
