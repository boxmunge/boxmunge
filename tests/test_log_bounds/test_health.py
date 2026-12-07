# SPDX-License-Identifier: Apache-2.0
"""retention-bounds: warns when logging.max_age is set but its bounds are
missing, stale or incomplete, and when they outlive an unset setting."""
from __future__ import annotations

from datetime import timedelta

from boxmunge.health_checks.retention_bounds import check_retention_bounds
from boxmunge.log_bounds import apply as bounds
from tests.test_log_bounds.conftest import NOW, set_age


def _apply(paths, layout, host, age):
    set_age(paths, age)
    return bounds.run(paths, layout=layout, host=host, now=NOW)


def _check(paths, layout, age, *, days_later: float = 0.5):
    set_age(paths, age)
    return check_retention_bounds(paths, layout=layout, now=NOW + timedelta(days=days_later))


def test_unset_and_never_applied_is_ok(paths, layout) -> None:
    result = _check(paths, layout, None)
    assert result.status == "ok" and "not set" in result.detail


def test_set_but_never_applied_warns(paths, layout) -> None:
    result = _check(paths, layout, "30d")
    assert result.status == "warn"
    assert "drop-in is missing" in result.detail and "never applied" in result.detail


def test_applied_and_fresh_is_ok(paths, layout, host) -> None:
    assert _apply(paths, layout, host, "30d").ok
    assert _check(paths, layout, "30d").status == "ok"


def test_stale_after_two_days(paths, layout, host) -> None:
    assert _apply(paths, layout, host, "30d").ok
    result = _check(paths, layout, "30d", days_later=2.1)
    assert result.status == "warn" and "over 2 days ago" in result.detail


def test_a_changed_setting_warns_until_applied(paths, layout, host) -> None:
    assert _apply(paths, layout, host, "30d").ok
    result = _check(paths, layout, "14d")
    assert result.status == "warn" and "last run applied 30d" in result.detail


def test_a_source_left_unbounded_warns(paths, layout, host, root) -> None:
    (root / "etc/audit/auditd.conf").write_text("num_logs = 5\nnum_logs = 6\n")
    assert not _apply(paths, layout, host, "30d").ok
    result = _check(paths, layout, "30d")
    assert result.status == "warn" and "auditd:" in result.detail


def test_bounds_left_after_unsetting_warn(paths, layout, host) -> None:
    assert _apply(paths, layout, host, "30d").ok
    result = _check(paths, layout, None)
    assert result.status == "warn" and "still installed" in result.detail
    assert _apply(paths, layout, host, None).ok
    assert _check(paths, layout, None).status == "ok"


def test_a_wrong_value_is_host_configs_to_report(paths, layout) -> None:
    assert _check(paths, layout, "12h").status == "ok"


def test_is_registered_in_the_health_report(paths) -> None:
    from boxmunge.commands.health_cmd import _checks
    assert "retention-bounds" in dict(_checks(paths))
