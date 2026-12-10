# SPDX-License-Identifier: Apache-2.0
"""Interrupted self-tests warn, including when health runs for probation."""
from datetime import datetime, timezone
import os
from pathlib import Path

import pytest

from boxmunge.commands.health_cmd import HealthReport, _checks, run_guarded
from boxmunge.health_checks.self_test import check_self_test
from boxmunge.paths import SELF_TEST_PROJECT

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize("age, status, detail", [
    (None, "ok", "no marked self-test left over"),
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
