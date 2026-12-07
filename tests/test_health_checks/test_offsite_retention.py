"""offsite-retention: warns while an off-site remote has no expiry."""
from __future__ import annotations

import pytest

from boxmunge.health_checks.offsite_retention import check_offsite_retention
from boxmunge.paths import BoxPaths

BASE = "hostname: box.example.test\nadmin_email: ops@example.test\n"
REMOTE = "backup_remote: offsite:bucket/boxmunge\n"


def _check(paths: BoxPaths, extra: str):
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(BASE + extra)
    return check_offsite_retention(paths)


def test_warns_with_a_remote_and_no_expiry(paths: BoxPaths) -> None:
    result = _check(paths, REMOTE)
    assert result.status == "warn"
    assert "backup_remote_max_age" in result.detail
    assert "backup_remote_lifecycle: external" in result.detail


@pytest.mark.parametrize("extra", ["backup_remote_max_age: 35d\n",
                                   "backup_remote_lifecycle: external\n"])
def test_quiet_once_an_expiry_is_chosen(paths: BoxPaths, extra: str) -> None:
    assert _check(paths, REMOTE + extra).status == "ok"


def test_quiet_without_a_remote(paths: BoxPaths) -> None:
    assert _check(paths, "").status == "ok"


def test_never_an_error_when_the_config_is_unreadable(paths: BoxPaths) -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("not: [valid")
    assert check_offsite_retention(paths).status == "ok"


def test_a_wrong_value_counts_as_set(paths: BoxPaths) -> None:
    """host-config reports the value; this check does not warn twice."""
    assert _check(paths, REMOTE + "backup_remote_max_age: 12h\n").status == "ok"


def test_is_registered_in_the_health_report(paths: BoxPaths) -> None:
    from boxmunge.commands.health_cmd import _checks
    assert "offsite-retention" in dict(_checks(paths))
