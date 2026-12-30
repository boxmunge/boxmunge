# SPDX-License-Identifier: Apache-2.0
"""A release auto-update skips because the box's blocklist lists it is never
skipped silently: logged, alerted (at most daily per version), shown by the
platform-updates health check, and said to be one an upgrade on this box
blocklisted (root's record) or not."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from boxmunge.blocklisted_update import record_blocklisted
from boxmunge.commands.auto_update_cmd import run_auto_update
from boxmunge.health_checks.platform_updates import check_platform_updates
from boxmunge.upgrade_state import (
    add_to_blocklist, is_blocklisted, recorded_blocklisting, remove_from_blocklist,
)
from boxmunge.version import write_installed_version

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def healthy_os_updates(monkeypatch) -> None:
    from boxmunge.os_updates import OsUpdateStatus
    monkeypatch.setattr("boxmunge.os_updates.inspect_os_updates",
                        lambda: OsUpdateStatus(stamp_age=timedelta(hours=1)))


@pytest.fixture
def box(paths):
    for d in (paths.upgrade_state, paths.state, paths.root / "logs"):
        d.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: t\n")
    write_installed_version(paths, "0.3.5", "abc1234")
    return paths


@pytest.fixture
def sent():
    calls: list[dict] = []

    def fake(paths, title, body, **kwargs):
        calls.append({"title": title, "body": body, **kwargs})
        return True
    with patch("boxmunge.blocklisted_update.notify", fake):
        yield calls


def _skipped(version="0.3.6", cls="security"):
    return {"action": "blocklisted", "version": version, "class": cls, "source": "endpoint",
            "manual": None, "track": None, "current_version": "0.3.5", "blocked": None}


def _log(paths) -> list[dict]:
    return [json.loads(x) for x in (paths.root / "logs" / "boxmunge.log").read_text().splitlines()]


def test_blocklisting_is_recorded_root_side_and_cleared_with_it(box):
    add_to_blocklist(box, "0.3.6", "preflight_failed: dry_run")
    assert recorded_blocklisting(box, "0.3.6")["reason"] == "preflight_failed: dry_run"
    assert box.blocklist_record.parent == box.upgrade_root
    assert box.blocklist_record.stat().st_mode & 0o077 == 0
    remove_from_blocklist(box, "0.3.6")
    assert not is_blocklisted(box, "0.3.6")
    assert recorded_blocklisting(box, "0.3.6") is None


def test_a_recorded_skip_is_logged_alerted_and_shown_by_health(box, sent):
    add_to_blocklist(box, "0.3.6", "health_probation")
    record_blocklisted(box, _skipped(), now=NOW)
    assert len(sent) == 1 and sent[0]["priority"] == 1
    assert sent[0]["title"] == "Security release 0.3.6 is blocklisted on this box"
    assert "an upgrade to it failed on this box (health_probation)" in sent[0]["body"]
    assert "moves on by itself when a newer release is published" in sent[0]["body"]
    assert "`upgrade --clear-blocklist 0.3.6`, then `upgrade`, from the deploy shell" in sent[0]["body"]
    assert "sudo" not in sent[0]["body"]
    warned = [e for e in _log(box) if e.get("level") == "warn" and "0.3.6" in e["msg"]]
    assert warned and warned[0]["detail"]["recorded"] is True
    check = check_platform_updates(box)
    assert check.status == "warn" and "0.3.6 is not being installed" in check.detail


def test_an_entry_no_upgrade_recorded_is_said_to_be_one(box, sent):
    box.blocklist.write_text(json.dumps({"0.3.6": {"reason": "x"}}))
    record_blocklisted(box, _skipped("0.3.6", "breakfix"), now=NOW)
    assert len(sent) == 1
    assert "Non-breaking release 0.3.6 is not being installed" in sent[0]["body"]
    assert "no failed upgrade on this box recorded blocklisting it" in sent[0]["body"]


def test_the_alert_repeats_at_most_daily_per_version(box, sent):
    record_blocklisted(box, _skipped(), now=NOW)
    record_blocklisted(box, _skipped(), now=NOW + timedelta(hours=23))
    assert len(sent) == 1
    record_blocklisted(box, _skipped(), now=NOW + timedelta(hours=25))
    record_blocklisted(box, _skipped("0.3.7"), now=NOW + timedelta(hours=26))
    assert len(sent) == 3


def test_a_stored_time_later_than_now_is_due(box, sent):
    record_blocklisted(box, _skipped(), now=NOW + timedelta(days=400))
    record_blocklisted(box, _skipped(), now=NOW)
    record_blocklisted(box, _skipped(), now=NOW + timedelta(hours=1))
    assert len(sent) == 2


@pytest.mark.parametrize("action", ["blocklisted", "upgrade"])
@patch("os.execvp")
@patch("boxmunge.upgrade_discovery.discover_update")
def test_a_failure_here_never_stops_the_run(mock_discover, mock_exec, box, capsys, action):
    result = {**_skipped(), "action": action, "url": "https://example.com"}
    mock_discover.return_value = result
    with patch("boxmunge.blocklisted_update.record_blocklisted", side_effect=OSError("disk full")), \
            patch("boxmunge.blocked_update.record_blocked") as blocked, \
            patch("boxmunge.manual_update.record_manual") as manual:
        run_auto_update(box)
    assert mock_exec.called == (action == "upgrade") and manual.called == (action == "blocklisted")
    blocked.assert_called_once()
    assert "blocklist holds back: disk full" in capsys.readouterr().err
    assert any(e["level"] == "error" and "disk full" in e["msg"] for e in _log(box))


def test_an_undelivered_alert_is_retried(box):
    with patch("boxmunge.blocklisted_update.notify", return_value=False) as notify:
        record_blocklisted(box, _skipped(), now=NOW)
        record_blocklisted(box, _skipped(), now=NOW + timedelta(minutes=5))
    assert notify.call_count == 2


def test_a_check_that_skips_nothing_clears_the_health_warning(box, sent):
    record_blocklisted(box, _skipped(), now=NOW)
    record_blocklisted(box, {"action": "up_to_date", "current_version": "0.3.5",
                             "blocked": None, "manual": None, "track": None, "source": "endpoint"}, now=NOW)
    assert check_platform_updates(box).status == "ok"


@patch("os.execvp")
@patch("boxmunge.upgrade_discovery.discover_update")
def test_auto_update_alerts_on_a_blocklisted_release(mock_discover, mock_exec, box, sent):
    mock_discover.return_value = _skipped()
    assert run_auto_update(box) == 0
    mock_exec.assert_not_called()
    assert len(sent) == 1 and "0.3.6" in sent[0]["title"]


def test_the_alert_record_makes_a_missing_upgrade_root_root_only(box, sent):
    assert not box.upgrade_root.exists()
    record_blocklisted(box, _skipped(), now=NOW)
    assert box.upgrade_root.is_dir() and box.upgrade_root.stat().st_mode & 0o777 == 0o700
    assert box.blocklisted_alert.stat().st_mode & 0o077 == 0


def test_the_alert_record_refuses_a_linked_upgrade_root(box, sent, tmp_path):
    from boxmunge.upgrade_state import UpgradeStateError
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    box.upgrade_root.symlink_to(elsewhere)
    with pytest.raises(UpgradeStateError, match="is a symlink"):
        record_blocklisted(box, _skipped(), now=NOW)
    assert list(elsewhere.iterdir()) == []
