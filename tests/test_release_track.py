# SPDX-License-Identifier: Apache-2.0
"""A newer release track: one low-priority notice when it opens, then a
reminder at most every 30 days, whatever is released on it."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from boxmunge.blocked_update import read_blocked_state
from boxmunge.commands.auto_update_cmd import run_auto_update
from boxmunge.health_checks.platform_updates import check_platform_updates
from boxmunge.manual_update import read_manual, record_manual
from boxmunge.release_track import TrackStateError, notice_text, read_track
from boxmunge.version import write_installed_version

GH = "https://github.com/boxmunge/boxmunge/releases/tag/v"
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
R13 = {"breaking_release": "0.13.0"}


def _offer(version, cls="breakfix"):
    return {"version": version, "url": f"{GH}{version}", "class": cls}


def _result(version="0.13.8", reason=R13, exhausted=True, blocked=None):
    return {"action": "up_to_date", "current_version": "0.12.11", "blocked": blocked,
            "manual": version and _offer(version), "source": "endpoint",
            "track": reason and {"reason": reason, "exhausted": exhausted}}


@pytest.fixture
def box(paths):
    write_installed_version(paths, "0.12.11", "abc1234")
    paths.config_file.write_text("hostname: t\n")
    return paths


@pytest.fixture
def sent():
    calls: list[dict] = []

    def fake(paths, title, body, **kwargs):
        calls.append({"title": title, "body": body, **kwargs})
        return fake.delivered
    fake.calls, fake.delivered = calls, True
    with patch("boxmunge.release_track.notify", fake), \
            patch("boxmunge.manual_update.notify", fake), \
            patch("boxmunge.blocked_update.notify", fake):
        yield fake


def test_the_notice_says_why_it_is_manual_and_what_to_do():
    assert notice_text(R13, "0.13.8", exhausted=True) == (
        "This box's release track has no newer release it can install by itself. The newest "
        "track starts with the breaking release 0.13.0 (newest release: 0.13.8). Automatic "
        "updates never cross a breaking release, so moving to it is a manual upgrade: ask your "
        "agent to run `upgrade-howto`")
    major = notice_text({"major": 1}, "1.0.2", exhausted=True)
    assert "The newest track is major version 1 (newest release: 1.0.2)" in major
    assert "never cross a major version" in major and "breaking" not in major


def test_no_claim_of_no_newer_releases_while_one_is_reachable():
    text = notice_text(R13, "0.13.8", exhausted=False)
    assert "no newer release" not in text
    assert "manual upgrade" in text and "`upgrade-howto`" in text


def test_one_low_priority_notice_when_the_track_opens(box, sent):
    for hours in range(0, 29 * 24, 4):
        record_manual(box, _result(), now=T0 + timedelta(hours=hours))
    assert [c["priority"] for c in sent.calls] == [-1]
    assert notice_text(R13, "0.13.8", exhausted=True) in sent.calls[0]["body"]
    assert f"{GH}0.13.8" in sent.calls[0]["body"]


def test_new_versions_on_the_same_track_send_nothing(box, sent):
    for day, version in enumerate(["0.13.0", "0.13.1", "0.13.8", "0.14.0"]):
        record_manual(box, _result(version), now=T0 + timedelta(days=day))
    assert len(sent.calls) == 1
    assert read_track(box)["version"] == "0.14.0"


def test_reminder_after_30_days_names_the_newest_release(box, sent):
    record_manual(box, _result("0.13.0"), now=T0)
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=30) - timedelta(minutes=1))
    assert len(sent.calls) == 1
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=30))
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=59))
    assert len(sent.calls) == 2
    assert sent.calls[1]["priority"] == -1 and "0.13.8" in sent.calls[1]["body"]


def test_another_track_is_announced_at_once(box, sent):
    record_manual(box, _result(), now=T0)
    record_manual(box, _result("1.0.0", {"major": 1}), now=T0 + timedelta(days=1))
    assert len(sent.calls) == 2


def test_undelivered_notice_is_recorded_for_health_and_retried(box, sent):
    sent.delivered = False
    record_manual(box, _result(), now=T0)
    assert read_track(box)["notified_at"] is None and read_track(box)["version"] == "0.13.8"
    assert read_manual(box) is None
    sent.delivered = True
    record_manual(box, _result(), now=T0 + timedelta(hours=4))
    record_manual(box, _result(), now=T0 + timedelta(hours=8))
    assert len(sent.calls) == 2


def test_a_newest_release_that_is_a_security_one_keeps_the_track_quietly(box, sent):
    """It has its own alert; the next ordinary release announces nothing again."""
    record_manual(box, _result("0.13.1"), now=T0)
    record_manual(box, _result(None), now=T0 + timedelta(days=1))
    assert read_track(box)["version"] is None
    record_manual(box, _result("0.13.3"), now=T0 + timedelta(days=2))
    assert len(sent.calls) == 1


def test_a_track_first_seen_on_a_security_release_is_announced_later(box, sent):
    record_manual(box, _result(None), now=T0)
    assert sent.calls == []
    record_manual(box, _result("0.13.3"), now=T0 + timedelta(days=1))
    assert len(sent.calls) == 1


def test_an_explicit_no_track_clears_the_track_and_keeps_once_per_version(box, sent):
    record_manual(box, _result("0.13.8"), now=T0)
    record_manual(box, _result("0.13.8", reason=None), now=T0)
    assert len(sent.calls) == 1 and not box.platform_update_track.exists()
    record_manual(box, _result("0.13.9", reason=None), now=T0)
    assert sent.calls[1]["title"] == "0.13.9 needs a manual upgrade"
    record_manual(box, _result(None, reason=None), now=T0)
    assert not box.platform_manual_update.exists()


@pytest.mark.parametrize("version", ["0.13.8", None])
def test_an_answer_that_does_not_say_keeps_the_track(box, sent, version):
    """The field goes away and comes back within 30 days: nothing more is said."""
    record_manual(box, _result("0.13.8"), now=T0)
    kept = box.platform_update_track.read_text()
    for day in (1, 2):
        record_manual(box, {**_result(version, reason=None), "track_unknown": True},
                      now=T0 + timedelta(days=day))
        assert box.platform_update_track.read_text() == kept
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=3))
    assert len(sent.calls) == 1
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=30))
    assert len(sent.calls) == 2


def test_a_second_track_is_announced_when_it_opens(box, sent):
    r15 = {"breaking_release": "0.15.0"}
    record_manual(box, _result("0.14.0"), now=T0)
    for day, version in enumerate(["0.15.0", "0.15.1", "0.15.2"], start=1):
        record_manual(box, _result(version, r15), now=T0 + timedelta(days=day))
    assert len(sent.calls) == 2
    assert "0.13.0" in sent.calls[0]["body"]
    assert "breaking release 0.15.0" in sent.calls[1]["body"]
    assert "0.13.0" not in sent.calls[1]["body"]


def test_a_stored_time_later_than_now_is_due_and_rewritten(box, sent):
    record_manual(box, _result(), now=T0 + timedelta(days=400))
    record_manual(box, _result(), now=T0)
    assert len(sent.calls) == 2 and read_track(box)["notified_at"] == T0.isoformat()
    record_manual(box, _result(), now=T0 + timedelta(days=1))
    assert len(sent.calls) == 2


def test_nothing_is_sent_that_could_not_be_recorded(box, sent):
    """Or it would go out again on every run."""
    box.platform_update_track.mkdir()
    with pytest.raises(OSError):
        record_manual(box, _result(), now=T0)
    assert sent.calls == []


@pytest.fixture
def log(box):
    return lambda: [json.loads(line) for line in box.log_file.read_text().splitlines()]


def test_a_failing_notice_never_stops_an_install(box, sent):
    box.platform_update_track.mkdir()
    offer = {**_result(), "action": "upgrade", **_offer("0.12.12", "security")}
    with patch("boxmunge.upgrade_discovery.discover_update", return_value=offer), \
            patch("os.execvp") as install:
        run_auto_update(box)
    install.assert_called_once()
    assert sent.calls == []


@pytest.mark.parametrize("action", ["up_to_date", "blocklisted"])
def test_a_failing_notice_never_stops_the_security_alert(box, sent, log, capsys, action):
    box.platform_update_track.mkdir()
    blocked = {**_offer("0.13.1", "security"), "reason": R13}
    result = {**_result("0.13.2", blocked=blocked), "action": action,
              **({"version": "0.12.12", "class": "breakfix"} if action == "blocklisted" else {})}
    with patch("boxmunge.upgrade_discovery.discover_update", return_value=result), \
            patch("boxmunge.blocklisted_update.notify", return_value=True):
        assert run_auto_update(box) == 0
    assert [c["title"] for c in sent.calls] == ["Security release 0.13.1 needs a manual upgrade"]
    assert "platform-update-track.json" in capsys.readouterr().err
    assert any(e["level"] == "error" and "notice" in e["msg"] for e in log())
    check = check_platform_updates(box)
    assert check.status == "warn" and "platform-update-track.json" in check.detail


def test_the_security_alert_goes_out_before_the_quiet_notice(box, sent):
    blocked = {**_offer("0.13.1", "security"), "reason": R13}
    with patch("boxmunge.upgrade_discovery.discover_update",
               return_value=_result("0.13.2", blocked=blocked)):
        run_auto_update(box)
    assert [c["priority"] for c in sent.calls] == [1, -1]


@pytest.mark.parametrize("raw", ["9" * 5000, "[" * 200_000,
                                 '{"reason": {"major": ' + "9" * 5000 + "}}"])
def test_unparsable_content_is_a_state_error_and_is_replaced(box, sent, capsys, raw):
    box.platform_update_track.write_text(raw)
    with pytest.raises(TrackStateError, match="platform-update-track.json"):
        read_track(box)
    record_manual(box, _result(), now=T0)
    assert "replacing it" in capsys.readouterr().err and read_track(box)["reason"] == R13


def test_the_older_state_file_keeps_its_shape_for_a_rollback(box, sent):
    """0.14.0 reads it strictly, and says nothing about a version it names."""
    record_manual(box, _result("0.13.7"), now=T0)
    record_manual(box, _result("0.13.8"), now=T0 + timedelta(days=1))
    assert json.loads(box.platform_manual_update.read_text()) == {
        "version": "0.13.8", "alerted_at": T0.isoformat()}


def test_an_older_state_file_is_read_without_a_word(box, sent, capsys):
    box.platform_manual_update.write_text(json.dumps(
        {"version": "0.13.7", "alerted_at": T0.isoformat()}))
    record_manual(box, _result(), now=T0)
    assert len(sent.calls) == 1 and "ERROR" not in capsys.readouterr().err


def test_corrupt_track_state_is_replaced_loudly(box, sent, capsys):
    box.platform_update_track.write_text("{nope")
    record_manual(box, _result(), now=T0)
    assert "platform-update-track.json" in capsys.readouterr().err
    assert len(sent.calls) == 1 and read_track(box)["reason"] == R13


GOOD = {"reason": R13, "version": "0.13.8", "exhausted": True, "notified_at": T0.isoformat()}


@pytest.mark.parametrize("change", [
    {"reason": None}, {"reason": {}}, {"reason": {"breaking_release": "x"}},
    {"reason": {"major": "1"}}, {"version": "x"}, {"exhausted": "yes"}, {"extra": 1},
    {"notified_at": "yesterday"}, {"notified_at": "2026-11-01T12:00:00"}])
def test_read_track_is_strict(box, change):
    box.platform_update_track.write_text(json.dumps(GOOD))
    assert read_track(box) == GOOD
    box.platform_update_track.write_text(json.dumps({**GOOD, **change}))
    with pytest.raises(TrackStateError, match="platform-update-track.json"):
        read_track(box)


def test_a_blocked_security_release_and_a_track_are_both_announced(box, sent):
    blocked = {**_offer("0.13.1", "security"), "reason": R13}
    with patch("boxmunge.upgrade_discovery.discover_update",
               return_value=_result("0.13.2", blocked=blocked)):
        assert run_auto_update(box) == 0
        assert run_auto_update(box) == 0
    assert sorted(c["priority"] for c in sent.calls) == [-1, 1]
    assert next(c for c in sent.calls if c["priority"] == 1)["title"] == (
        "Security release 0.13.1 needs a manual upgrade")
    assert read_blocked_state(box)["blocked"] == blocked
