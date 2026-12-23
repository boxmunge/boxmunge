# SPDX-License-Identifier: Apache-2.0
"""The self-test's row: its last result and pass, and an interrupted run.

Never an error: an error on two judged runs after an upgrade rolls the
platform back, and this row says nothing about the release that runs."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from boxmunge import self_test_record as rec
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, read_config, weekly_self_test_enabled
from boxmunge.paths import SELF_TEST_PROJECT
from boxmunge.safe_text import line
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NO_PASS_AFTER = timedelta(days=21)
# Could-not-run results in a row that warn: as many as one weekly run makes.
REPEATED = 3
_RETRY = "run `boxmunge self-test` to try again"


def _row(status: str, detail: str) -> HealthCheck:
    return HealthCheck("self-test", status, detail)


def check_self_test(paths: BoxPaths, *, now: datetime | None = None) -> HealthCheck:
    now = now or rec.now_utc()
    marker = paths.projects / SELF_TEST_PROJECT / ".self-test-canary"
    try:
        modified = datetime.fromtimestamp(marker.stat().st_mtime, now.tzinfo)
    except FileNotFoundError:
        return _last_result(paths, now)
    except OSError as e:
        return _row("warn", f"cannot inspect {marker}: {e}")
    if now - modified > timedelta(minutes=30):
        return _row("warn", "a self-test did not finish; run `boxmunge self-test` to clear it")
    return _row("ok", "self-test started within the last 30 minutes")


def _last_result(paths: BoxPaths, now: datetime) -> HealthCheck:
    try:
        record = rec.load(paths)
    except StateError as e:
        return _row("warn", f"{e}. Remove the file; the next self-test writes it again")
    passed = _passed(record, now)
    result = record.get("result", {})
    if "restore_failure" in record:
        return _row("warn", f"backup or restore of the built-in test project failed on "
                            f"{_failed(record['restore_failure'])}; "
                            f"{passed}; {_RETRY}")
    if record.get("not_run_count", 0) >= REPEATED:
        return _row("warn", f"the built-in test project could not be tested "
                            f"{record['not_run_count']} times in a row, last on "
                            f"{_failed(result)}; {passed}; {_RETRY}")
    try:
        weekly = weekly_self_test_enabled(read_config(paths)[0])
    except ConfigError as e:
        return _row("warn", f"{passed}; cannot tell whether the weekly run is on: {e}")
    if not weekly:
        return _row("ok", f"{passed}; the weekly run is off")
    counted_from = record.get("last_pass", record.get("first_at"))
    if counted_from is not None and now - rec.when(counted_from) > NO_PASS_AFTER:
        skip = record.get("skipped")
        why = f"; last skipped {skip['at'][:10]}: {skip['reason']}" if skip else ""
        return _row("warn", f"no pass of the built-in test project in {NO_PASS_AFTER.days} "
                            f"days: {passed}{why}; {_RETRY}")
    if result.get("outcome") == rec.COULD_NOT_RUN:
        return _row("ok", f"{passed}; the last run could not finish ({_failed(result)})")
    return _row("ok", passed)


def _failed(result: dict[str, Any]) -> str:
    return f"{result['at'][:10]}, step {result['step']}: {line(result['reason'])}"


def _passed(record: dict[str, Any], now: datetime) -> str:
    if "last_pass" not in record:
        return "no pass yet" if "result" in record else "not run yet (it runs weekly)"
    at = rec.when(record["last_pass"])
    days = max(0, (now - at).days)
    age = "today" if days == 0 else f"{days} day{'s' if days > 1 else ''} ago"
    return f"last passed {at:%Y-%m-%d} ({age})"
