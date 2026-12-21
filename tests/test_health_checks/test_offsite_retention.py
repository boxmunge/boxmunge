"""offsite-retention: warns while an off-site remote has no expiry."""
from __future__ import annotations

import os

import pytest

from boxmunge.health_checks.offsite_retention import check_offsite_retention
from boxmunge.holds import offsite_mirror
from boxmunge.paths import BoxPaths


@pytest.fixture(autouse=True)
def _mirror(paths: BoxPaths, monkeypatch) -> None:
    """As the daily retention-apply leaves it: nothing held, fresh."""
    monkeypatch.setattr(offsite_mirror, "ROOT_UID", os.geteuid())
    paths.config.mkdir(parents=True, exist_ok=True)
    paths.config.chmod(0o750)
    offsite_mirror.write_mirror(paths)

BASE = "hostname: box.example.test\n"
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


def test_quiet_without_a_remote_even_after_a_no_offsite_migration(paths: BoxPaths) -> None:
    """offsite-backup owns the missing remote; the migration's acknowledgement
    stays in its journal and no longer adds a second warning here."""
    from boxmunge.userns.journal import FORWARD, Journal, save_journal
    save_journal(paths, Journal(FORWARD, "committed", 1048576,
                                items={"offsite-ack": "2026-12-01 by=root how=typed"}))
    result = _check(paths, "")
    assert (result.status, result.detail) == ("ok", "no off-site remote is set (offsite-backup reports it)")


def test_never_an_error_when_the_config_is_unreadable(paths: BoxPaths) -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("not: [valid")
    assert check_offsite_retention(paths).status == "ok"


def test_a_wrong_value_counts_as_set(paths: BoxPaths) -> None:
    """host-config reports the value; this check does not warn twice."""
    assert _check(paths, REMOTE + "backup_remote_max_age: 12h\n").status == "ok"


def test_warns_when_expiry_is_stopped_for_want_of_the_mirror(paths: BoxPaths) -> None:
    offsite_mirror.mirror_path(paths).unlink()
    result = _check(paths, REMOTE + "backup_remote_max_age: 35d\n")
    assert result.status == "warn"
    assert "daily log-retention run, which retries at 04:30" in result.detail


def test_is_registered_in_the_health_report(paths: BoxPaths) -> None:
    from boxmunge.commands.health_cmd import _checks
    assert "offsite-retention" in dict(_checks(paths))
