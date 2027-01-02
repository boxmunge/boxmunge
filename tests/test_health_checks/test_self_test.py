# SPDX-License-Identifier: Apache-2.0
"""Interrupted self-tests warn, including when health runs for probation."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

import pytest

from boxmunge.commands.health_cmd import HealthReport, _checks, run_guarded
from boxmunge.health_checks.self_test import check_self_test
from boxmunge.paths import SELF_TEST_PROJECT
from boxmunge.state import write_state

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _config(paths):
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n")


@pytest.mark.parametrize("age, status, detail", [
    (None, "ok", "not run yet (it runs weekly)"),
    (-60, "ok", "self-test started within the last 30 minutes"),
    (90, "ok", "self-test started within the last 30 minutes"),
    (1800, "ok", "self-test started within the last 30 minutes"),
    (1801, "warn", "a self-test did not finish; run `boxmunge self-test` to clear it"),
])
def test_marker_age(paths, age, status, detail):
    project = paths.project_dir(SELF_TEST_PROJECT)
    project.mkdir()
    if age is not None:
        marker = project / ".self-test-canary"
        marker.touch()
        at = NOW.timestamp() - age
        os.utime(marker, (at, at))
    check = check_self_test(paths, now=NOW)
    assert (check.name, check.status, check.detail) == ("self-test", status, detail)


@pytest.mark.parametrize("error", [PermissionError(13, "denied"), OSError(5, "I/O error")])
def test_unreadable_marker_only_warns(paths, monkeypatch, error):
    def unreadable(self, **kwargs):
        raise error

    monkeypatch.setattr(Path, "stat", unreadable)
    check = check_self_test(paths, now=NOW)
    assert check.status == "warn" and "cannot inspect" in check.detail
    assert str(error) in check.detail
    assert HealthReport([check]).exit_code == 1


def test_registered_health_row_warns_without_triggering_probation_rollback(paths):
    marker = paths.project_dir(SELF_TEST_PROJECT) / ".self-test-canary"
    marker.parent.mkdir()
    marker.touch()
    os.utime(marker, (0, 0))
    check = run_guarded("self-test", dict(_checks(paths))["self-test"], paths)
    report = HealthReport([check])
    assert check.status == "warn"
    assert report.exit_code == 1  # probation rolls back only on exit 2
    assert "WARN self-test" in report.format_text()


def _ago(days: float) -> str:
    return (NOW - timedelta(days=days)).isoformat()


def _result(outcome: str, days: float = 1) -> dict:
    return {"outcome": outcome, "at": _ago(days), "step": "somewhere", "reason": "because",
            "trigger": "scheduled"}


@pytest.mark.parametrize("record, status, says", [
    ({"first_at": _ago(1)}, "ok", ["not run yet"]),
    ({"first_at": _ago(20)}, "ok", ["not run yet"]),
    ({"first_at": _ago(22)}, "warn", ["no pass of the built-in test project in 21 days", "not run yet"]),
    ({"first_at": _ago(90), "last_pass": _ago(3), "result": _result("passed", 3)},
     "ok", ["last passed 2026-12-07 (3 days ago)"]),
    ({"last_pass": _ago(22), "skipped": {"at": _ago(1), "reason": "an upgrade is in probation"}},
     "warn", ["no pass of the built-in test project in 21 days", "last skipped 2026-12-09: an upgrade is in probation"]),
    ({"last_pass": _ago(8), "result": _result("restore_failed"),
      "restore_failure": _result("restore_failed")},
     "warn", ["backup or restore of the built-in test project failed on 2026-12-09, step somewhere: because", "last passed"]),
    # A later run that could not start does not hide a failed restore.
    ({"result": _result("could_not_run"), "restore_failure": _result("restore_failed", 2),
      "not_run_count": 1}, "warn", ["backup or restore of the built-in test project failed on 2026-12-08"]),
    ({"last_pass": _ago(8), "result": _result("could_not_run"), "not_run_count": 2},
     "ok", ["last passed", "the last run could not finish"]),
    ({"last_pass": _ago(8), "result": _result("could_not_run"), "not_run_count": 3},
     "warn", ["the built-in test project could not be tested 3 times in a row"]),
    ({"last_pass": _ago(1), "a_later_release": {"kept": 1}}, "ok", ["1 day ago"]),
    ({"last_pass": "yesterday"}, "warn", ["is not a self-test record", "Remove the file"]),
    ({"result": {**_result("passed"), "outcome": "exploded"}}, "warn", ["unknown outcome"]),
])
def test_last_result(paths, record, status, says):
    write_state(paths.self_test_state, record)
    check = check_self_test(paths, now=NOW)
    assert check.status == status, check.detail
    for words in says:
        assert words in check.detail


def test_a_corrupt_file_warns_and_names_the_file(paths):
    paths.self_test_state.parent.mkdir(parents=True, exist_ok=True)
    paths.self_test_state.write_text("{")
    check = check_self_test(paths, now=NOW)
    assert check.status == "warn" and str(paths.self_test_state) in check.detail


def test_an_old_pass_is_quiet_with_the_weekly_run_off(paths):
    write_state(paths.self_test_state, {"last_pass": _ago(90)})
    paths.config_file.write_text("hostname: box.example.com\nself_test: {weekly: false}\n")
    check = check_self_test(paths, now=NOW)
    assert check.status == "ok" and "the weekly run is off" in check.detail
