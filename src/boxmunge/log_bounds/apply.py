# SPDX-License-Identifier: Apache-2.0
"""One run of `_retention-apply`: every source, then root's record of the run.

Each source is applied on its own: one that cannot be bounded (its config
missing, unparsable, or someone else's) is reported and the run goes on with
the rest, because refusing them all would keep visitor data past the bound
in every source for one source's fault. The run then exits 1, so the timer's
unit fails, and the record carries the problems for the `retention-bounds`
health check.

A wrong `logging.max_age` refuses the whole run (host_config_alert tells the
operator): it is never taken for unset.

The record (upgrade-root/log-bounds.json, root's alone) holds the setting
applied, when, and the problems. With the setting unset and no record, a
run writes nothing at all.
"""
from __future__ import annotations

import fcntl
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from boxmunge import root_record
from boxmunge.config import ConfigError
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.host_config_alert import load_for_job
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_error, log_operation
from boxmunge.log_bounds import auditd, boxmunge_logs, crowdsec_db, journald, text_logs
from boxmunge.log_bounds.base import BoundsError, Layout, Report
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.host import Host
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import parse_age

COMPONENT = "log-retention"
SETTING = "logging.max_age"
WHAT = "the log retention record"

# (source name, function(layout, host, horizon, report)), in the order run.
SOURCES = (
    (journald.SOURCE, journald.apply),
    (crowdsec_db.SOURCE, crowdsec_db.apply),
    ("crowdsec logs", text_logs.crowdsec),
    ("fail2ban log", text_logs.fail2ban),
    (auditd.SOURCE, auditd.apply),
)


def record_path(paths: BoxPaths):
    return paths.upgrade_root / "log-bounds.json"


def lock_path(paths: BoxPaths):
    return paths.upgrade_root / "log-bounds.lock"


@dataclass
class Outcome:
    report: Report
    max_age: str | None
    refused: str | None = None

    @property
    def ok(self) -> bool:
        return self.refused is None and not self.report.problems


def setting(paths: BoxPaths) -> timedelta | None:
    """`logging.max_age`, checked. Raises ConfigError (host_config_alert has
    told the operator) when it is wrong."""
    config = load_for_job(paths, COMPONENT, reads=(SETTING,))
    value = config["logging"].get("max_age")
    return None if value is None else parse_age(value)


def run(paths: BoxPaths, *, layout: Layout | None = None, host=None,
        now: datetime | None = None) -> Outcome:
    layout = layout or Layout.box()
    host = host or Host()
    now = now or datetime.now(timezone.utc)
    try:
        age = setting(paths)
    except ConfigError as e:
        log_error(COMPONENT, f"not applied: {e}", paths)
        return Outcome(Report(), None, refused=str(e))
    fd = open_root_lock(paths, lock_path(paths))
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return _locked(paths, layout, host, now, None if age is None else Horizon(age, now))
    finally:
        os.close(fd)


def _locked(paths: BoxPaths, layout: Layout, host, now: datetime,
            horizon: Horizon | None) -> Outcome:
    max_age = None if horizon is None else horizon.label()
    if horizon is not None:
        # Also archives boxmunge.log's active file if it is from an earlier day.
        log_operation(COMPONENT, f"applying {SETTING} {max_age}", paths)
    report = Report()
    for name, apply in SOURCES:
        try:
            apply(layout, host, horizon, report)
        except BoundsError as e:
            report.problem(name, str(e))
    try:
        boxmunge_logs.apply(paths, horizon, report)
    except BoundsError as e:
        report.problem(boxmunge_logs.SOURCE, str(e))
    _record(paths, max_age, report, now)
    if report.changed:
        log_operation(COMPONENT, "; ".join(report.done), paths)
    for problem in report.problems:
        log_error(COMPONENT, problem, paths)
    return Outcome(report, max_age)


def _record(paths: BoxPaths, max_age: str | None, report: Report, now: datetime) -> None:
    path = record_path(paths)
    exists = root_record.dir_ok(paths, create=False, what=WHAT) and os.path.lexists(path)
    if max_age is None and not report.changed and not report.problems:
        if exists:
            unlink_nofollow(path)    # unset and nothing left of an earlier setting
        return
    root_record.write_json(paths, path, {"max_age": max_age, "ran_at": now.isoformat(),
                                         "problems": report.problems}, WHAT)


def read_record(paths: BoxPaths) -> dict:
    """The last run's record ({} when none). Raises RecordError or PermissionError."""
    return root_record.read_json(paths, record_path(paths), WHAT)
