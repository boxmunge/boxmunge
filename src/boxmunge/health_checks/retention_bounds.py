# SPDX-License-Identifier: Apache-2.0
"""Health check: are the log age bounds `logging.max_age` asks for in place?

Warns (never errors, see host_config) when the setting is set but the daily
`retention-apply` has never run, last ran over two days ago, applied another
value, could not bound a source, or found logs it cannot bound by age (a
container's own log driver choice, say); also when journald's drop-in is missing,
or still there with the setting unset. The run's record is root's alone: run
as deploy, only the drop-in is checked.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, read_config
from boxmunge.log_bounds.apply import read_record
from boxmunge.log_bounds.base import Layout
from boxmunge.retention_config import parse_age
from boxmunge.root_record import RecordError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "retention-bounds"
STALE_AFTER = timedelta(days=2)
FIX = "the daily log-retention run (04:30) applies the setting; nothing needs running"


def check_retention_bounds(paths: BoxPaths, *, layout: Layout | None = None,
                           now: datetime | None = None) -> HealthCheck:
    layout = layout or Layout.box()
    now = now or datetime.now(timezone.utc)
    try:
        config, _ = read_config(paths)
        value = config["logging"].get("max_age") if isinstance(config["logging"], dict) else None
        wanted = None if value is None else f"{parse_age(value).days}d"
    except (ConfigError, ValueError):
        return HealthCheck(NAME, "ok", "not assessed: logging.max_age cannot be read "
                                       "(host-config reports it)")
    dropin = layout.journald_dropin.exists()
    try:
        record = read_record(paths)
    except PermissionError:
        record = None
    except RecordError as e:
        return HealthCheck(NAME, "warn", f"{e}; {FIX}")
    problems = _problems(wanted, record, dropin, now)
    if problems:
        return HealthCheck(NAME, "warn", "; ".join(problems))
    if wanted is None:
        return HealthCheck(NAME, "ok", "logging.max_age is not set: logs are bounded by size only")
    if record is None:
        return HealthCheck(NAME, "skip", "needs root to read the last run's record; "
                                         "journald's drop-in is in place")
    return HealthCheck(NAME, "ok", f"logs bounded at {wanted}; last applied {record['ran_at']}")


def _problems(wanted: str | None, record: dict | None, dropin: bool,
              now: datetime) -> list[str]:
    if wanted is None:
        out = [] if not dropin else [
            f"logging.max_age is unset but journald's retention drop-in is still installed; {FIX}"]
        if record and record.get("problems"):
            out.append(f"removing the bounds did not finish: {'; '.join(record['problems'])}")
        return out
    out = [] if dropin else [f"logging.max_age is {wanted} but journald's retention drop-in "
                             f"is missing; {FIX}"]
    if record is None:
        return out
    if not record:
        return out + [f"logging.max_age is {wanted} but the bounds were never applied; {FIX}"]
    if record.get("max_age") != wanted:
        out.append(f"logging.max_age is {wanted} but the last run applied "
                   f"{record.get('max_age') or 'nothing'}; {FIX}")
    try:
        ran = datetime.fromisoformat(str(record.get("ran_at")))
    except ValueError:
        ran = None
    if ran is None or now - ran > STALE_AFTER:
        out.append(f"the log retention run last ran {record.get('ran_at')}, over 2 days ago; "
                   f"check `systemctl status boxmunge-log-retention.timer`")
    if record.get("problems"):
        out.append(f"the last run could not bound: {'; '.join(record['problems'])}")
    if record.get("warnings"):
        out.append(f"not bounded by age: {'; '.join(record['warnings'])}")
    return out
