"""Tests for auto-update orchestration — discovery is delegated to upgrade_discovery."""

import json
from unittest.mock import patch

import pytest

from boxmunge.commands.auto_update_cmd import run_auto_update
from boxmunge.paths import BoxPaths

BASE = "hostname: t\n"
URL = "https://github.com/boxmunge/boxmunge/releases/tag/v0.3.6"


@pytest.fixture(autouse=True)
def healthy_os_updates(monkeypatch) -> None:
    """These tests are about platform releases; OS updates are tested in
    test_os_update_alert.py."""
    from datetime import timedelta
    from boxmunge.os_updates import OsUpdateStatus
    monkeypatch.setattr("boxmunge.os_updates.inspect_os_updates",
                        lambda: OsUpdateStatus(stamp_age=timedelta(hours=1)))


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    paths.config_file.write_text(BASE)
    return paths


def _upgrade(cls: str, **extra) -> dict:
    return {"action": "upgrade", "version": "0.3.6", "url": URL, "class": cls,
            "source": "endpoint", "current_version": "0.3.5", "blocked": None,
            "manual": None, "track": None, **extra}


def _up_to_date(blocked=None) -> dict:
    return {"action": "up_to_date", "current_version": "0.3.5", "blocked": blocked,
            "manual": None, "track": None, "source": "endpoint"}


BLOCKED = {"version": "0.4.2", "class": "security",
           "url": "https://github.com/boxmunge/boxmunge/releases/tag/v0.4.2",
           "reason": {"breaking_release": "0.4.0"}}


def _log_entries(paths: BoxPaths) -> list[dict]:
    log_file = paths.root / "logs" / "boxmunge.log"
    return [json.loads(line) for line in log_file.read_text().splitlines() if line.strip()]


class TestPolicy:
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_breakfix_enabled_by_default(self, mock_discover, box) -> None:
        mock_discover.return_value = _up_to_date()
        assert run_auto_update(box) == 0
        assert mock_discover.call_args.kwargs["mode"] == "breakfix"

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_breakfix_disabled_applies_security_only(self, mock_discover, box) -> None:
        box.config_file.write_text(BASE + "auto_update:\n  breakfix: false\n")
        mock_discover.return_value = _up_to_date()
        assert run_auto_update(box) == 0
        assert mock_discover.call_args.kwargs["mode"] == "security"

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_invalid_policy_fails_loudly(self, mock_discover, box, capsys) -> None:
        box.config_file.write_text(BASE + "auto_update:\n  breakfix: \"no\"\n")
        assert run_auto_update(box) == 1
        mock_discover.assert_not_called()
        assert "auto_update.breakfix" in capsys.readouterr().err


class TestDispatch:
    """run_auto_update dispatches on the four discover_update action types."""

    @pytest.mark.parametrize("cls", ["security", "breakfix"])
    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_upgrade_dispatches_to_shim_with_class(
        self, mock_discover, mock_exec, box, cls
    ) -> None:
        mock_discover.return_value = _upgrade(cls)
        run_auto_update(box)
        shim = str(box.bin / "boxmunge-upgrade")
        mock_exec.assert_called_once_with(shim, [shim, "run", "0.3.6", URL, cls])

    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_upgrade_logs_the_class(self, mock_discover, mock_exec, box, capsys) -> None:
        mock_discover.return_value = _upgrade("breakfix")
        run_auto_update(box)
        assert "Applying non-breaking release 0.3.6" in capsys.readouterr().out
        entry = [e for e in _log_entries(box) if e.get("component") == "auto-update"][-1]
        assert entry["msg"] == "Applying non-breaking release 0.3.6"
        assert entry["detail"]["class"] == "breakfix"
        assert entry["detail"]["policy"] == "breakfix"

    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_github_fallback_is_warned(self, mock_discover, mock_exec, box, capsys) -> None:
        mock_discover.return_value = _upgrade("security", source="github",
                                              endpoint_error="connection refused")
        run_auto_update(box)
        assert "connection refused" in capsys.readouterr().err
        levels = [e["level"] for e in _log_entries(box) if e.get("component") == "auto-update"]
        assert "warn" in levels

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_each_discovery_is_recorded_for_health(self, mock_discover, box) -> None:
        mock_discover.return_value = {"action": "error", "message": "x",
                                      "endpoint_error": "it answered HTTP 503 (down)"}
        assert run_auto_update(box) == 1
        state = json.loads(box.update_discovery_state.read_text())
        assert state["last_error"] == "it answered HTTP 503 (down)"
        mock_discover.return_value = _up_to_date()
        assert run_auto_update(box) == 0
        assert json.loads(box.update_discovery_state.read_text())["last_error"] is None

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_held_releases_are_reported(self, mock_discover, box, capsys) -> None:
        mock_discover.return_value = {**_up_to_date(), "held": ["0.3.6"]}
        assert run_auto_update(box) == 0
        assert "0.3.6" in capsys.readouterr().out
        held = [e for e in _log_entries(box)
                if e.get("component") == "auto-update" and "held" in e["msg"]]
        assert held and held[0]["detail"]["held"] == ["0.3.6"]

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_an_unusable_track_is_warned(self, mock_discover, box, capsys) -> None:
        mock_discover.return_value = {**_up_to_date(), "track_error": "'latest_track' is odd"}
        assert run_auto_update(box) == 0
        assert "'latest_track' is odd" in capsys.readouterr().err
        assert any("'latest_track' is odd" in e["msg"] and e["level"] == "warn"
                   for e in _log_entries(box))

    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_blocklisted_skipped_no_exec(self, mock_discover, mock_exec, box) -> None:
        mock_discover.return_value = {"action": "blocklisted", "version": "0.3.6",
                                      "class": "breakfix", "source": "endpoint", "manual": None,
                                      "track": None,
                                      "current_version": "0.3.5", "blocked": None}
        assert run_auto_update(box) == 0
        mock_exec.assert_not_called()

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_error_action_returns_one(self, mock_discover, box) -> None:
        mock_discover.return_value = {"action": "error", "message": "endpoint unreachable"}
        assert run_auto_update(box) == 1

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_unknown_action_returns_one(self, mock_discover, box) -> None:
        mock_discover.return_value = {"action": "wat"}
        assert run_auto_update(box) == 1


class TestBlocked:
    """Nothing to install, but a security or break-fix release is out of
    reach: alert the operator (priority 1) and record it for `health`."""

    @pytest.fixture
    def sent(self):
        calls: list[dict] = []

        def fake(paths, title, body, **kwargs):
            calls.append({"title": title, "body": body, **kwargs})
            return True
        with patch("boxmunge.blocked_update.notify", fake):
            yield calls

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_up_to_date_but_blocked_alerts(self, mock_discover, box, sent, capsys) -> None:
        mock_discover.return_value = _up_to_date(BLOCKED)
        assert run_auto_update(box) == 0
        assert len(sent) == 1 and sent[0]["priority"] == 1
        assert "Security release 0.4.2 cannot be installed automatically" in sent[0]["body"]
        assert "0.4.2" in capsys.readouterr().out
        state = json.loads(box.platform_update_state.read_text())
        assert state["blocked"] == BLOCKED
        assert state["alerted"]["version"] == "0.4.2"

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_blocklisted_but_blocked_alerts(self, mock_discover, box, sent) -> None:
        mock_discover.return_value = {"action": "blocklisted", "version": "0.3.6",
                                      "class": "security", "source": "endpoint", "manual": None,
                                      "track": None,
                                      "current_version": "0.3.5", "blocked": BLOCKED}
        assert run_auto_update(box) == 0
        assert len(sent) == 1

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_second_run_does_not_repeat(self, mock_discover, box, sent) -> None:
        mock_discover.return_value = _up_to_date(BLOCKED)
        run_auto_update(box)
        run_auto_update(box)
        assert len(sent) == 1

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_nothing_blocked_records_clear_state(self, mock_discover, box, sent) -> None:
        mock_discover.return_value = _up_to_date()
        assert run_auto_update(box) == 0
        assert sent == []
        assert json.loads(box.platform_update_state.read_text())["blocked"] is None

    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_an_installing_run_alerts_first(self, mock_discover, mock_exec, box, sent) -> None:
        """An install that is refused on every run must not hide the release out of reach."""
        mock_exec.side_effect = lambda *a: sent.append("installed")
        mock_discover.return_value = _upgrade("breakfix", blocked=BLOCKED)
        run_auto_update(box)
        assert sent[0]["title"] == "Security release 0.4.2 needs a manual upgrade"
        assert sent[1:] == ["installed"]
        assert json.loads(box.platform_update_state.read_text())["blocked"] == BLOCKED

    @pytest.mark.parametrize("failure", [OSError("disk full"), KeyError("url")])
    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_a_failing_alert_never_stops_an_install(self, mock_discover, mock_exec, box, capsys,
                                                    failure) -> None:
        mock_discover.return_value = _upgrade("breakfix", blocked=BLOCKED)
        with patch("boxmunge.blocked_update.record_blocked", side_effect=failure):
            run_auto_update(box)
        mock_exec.assert_called_once()
        assert "Cannot record the security release out of reach" in capsys.readouterr().err
        assert any(e["level"] == "error" and "out of reach" in e["msg"] for e in _log_entries(box))

    @pytest.mark.parametrize("record, says", [
        ("boxmunge.os_update_alert.record_os_updates", "whether OS updates arrive"),
        ("boxmunge.discovery_freshness.record_discovery", "the version-check service's answer"),
        ("boxmunge.blocklisted_update.record_blocklisted", "the release this box's blocklist holds back")])
    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_a_record_that_cannot_be_written_never_stops_an_install(self, mock_discover, mock_exec, box, sent,
                                                                    capsys, record, says) -> None:
        mock_discover.return_value = _upgrade("security", blocked=BLOCKED)
        with patch(record, side_effect=OSError("disk full")):
            run_auto_update(box)
        mock_exec.assert_called_once()
        assert f"Cannot record {says}: disk full" in capsys.readouterr().err and len(sent) == 1

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_an_error_after_a_usable_answer_still_alerts(self, mock_discover, box, sent) -> None:
        mock_discover.return_value = {"action": "error", "message": "0.3.6 is held", "blocked": BLOCKED,
                                      "current_version": "0.3.5", "source": "endpoint"}
        assert run_auto_update(box) == 1
        assert [c["priority"] for c in sent] == [1]

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_failed_discovery_leaves_state_alone(self, mock_discover, box, sent) -> None:
        mock_discover.return_value = {"action": "error", "message": "down"}
        assert run_auto_update(box) == 1
        assert not box.platform_update_state.exists()


class TestUpgradeLock:
    """C-21: discovery runs under upgrade.lock."""

    def _hold(self, paths: BoxPaths) -> int:
        import fcntl
        import os
        paths.upgrade_lock.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(paths.upgrade_lock, os.O_CREAT | os.O_WRONLY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @patch("boxmunge.commands.auto_update_cmd.LOCK_WAIT_SECS", 0.2)
    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_skips_discovery_while_an_upgrade_runs(self, mock_discover, mock_exec, box) -> None:
        import os
        fd = self._hold(box)
        try:
            assert run_auto_update(box) == 0
        finally:
            os.close(fd)
        mock_discover.assert_not_called()
        mock_exec.assert_not_called()

    @patch("boxmunge.commands.auto_update_cmd.LOCK_WAIT_SECS", 10)
    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_waits_for_a_lock_released_within_the_wait(self, mock_discover, mock_exec, box) -> None:
        """A readiness check holds upgrade.lock for minutes; auto-update waits
        it out rather than skip, so checks cannot hold off a security fix."""
        import os
        import threading
        mock_discover.return_value = _upgrade("security")
        fd = self._hold(box)
        threading.Timer(0.5, os.close, (fd,)).start()
        run_auto_update(box)
        mock_discover.assert_called_once()
        mock_exec.assert_called_once()

    @patch("boxmunge.commands.auto_update_cmd.LOCK_WAIT_SECS", 0.1)
    @patch("boxmunge.commands.auto_update_cmd.log_error")
    @patch("boxmunge.commands.auto_update_cmd.log_warning")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_a_lock_held_past_the_wait_is_counted_and_a_second_is_an_error(
            self, mock_discover, mock_warning, mock_error, box) -> None:
        import os
        fd = self._hold(box)
        try:
            assert run_auto_update(box) == 0
            assert (box.upgrade_root / "auto-update-lock-skips").read_text() == "1\n"
            assert mock_warning.call_count == 1 and mock_error.call_count == 0
            assert run_auto_update(box) == 0
        finally:
            os.close(fd)
        mock_discover.assert_not_called()
        assert mock_error.call_count == 1
        message = mock_error.call_args.args[1]
        assert "could not take upgrade.lock 2 times in a row" in message
        assert "sudo lslocks | grep upgrade.lock" in message
        assert (box.upgrade_root / "auto-update-lock-skips").stat().st_mode & 0o077 == 0

    @patch("os.execvp")
    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_taking_the_lock_clears_the_skip_count(self, mock_discover, mock_exec, box) -> None:
        mock_discover.return_value = _up_to_date()
        box.upgrade_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        (box.upgrade_root / "auto-update-lock-skips").write_text("1\n")
        run_auto_update(box)
        assert not (box.upgrade_root / "auto-update-lock-skips").exists()

    def test_upgrade_lock_waits_then_gives_up(self, paths) -> None:
        import os
        import time
        import pytest
        from boxmunge.upgrade_state import UpgradeInProgress, upgrade_lock
        fd = self._hold(paths)
        try:
            start = time.monotonic()
            with pytest.raises(UpgradeInProgress):
                with upgrade_lock(paths, wait=0.5):
                    pass
            assert time.monotonic() - start >= 0.5
        finally:
            os.close(fd)

    @patch("boxmunge.upgrade_discovery.discover_update")
    def test_discovery_holds_the_lock_and_releases_it_before_exec(self, mock_discover, box) -> None:
        from boxmunge.upgrade_state import UpgradeInProgress, upgrade_lock
        held_during_discovery = []

        def discover(*_a, **_k):
            try:
                with upgrade_lock(box):
                    held_during_discovery.append(False)
            except UpgradeInProgress:
                held_during_discovery.append(True)
            return _upgrade("security")

        mock_discover.side_effect = discover

        def exec_shim(*_a):
            with upgrade_lock(box):  # raises if still held
                pass

        with patch("os.execvp", side_effect=exec_shim):
            run_auto_update(box)
        assert held_during_discovery == [True]

    def test_symlinked_lock_is_refused(self, paths, tmp_path) -> None:
        import pytest
        from boxmunge.upgrade_state import upgrade_lock
        paths.upgrade_lock.parent.mkdir(parents=True, exist_ok=True)
        victim = tmp_path / "victim"
        victim.write_text("keep")
        paths.upgrade_lock.symlink_to(victim)
        with pytest.raises(OSError):
            with upgrade_lock(paths):
                pass
        assert victim.read_text() == "keep"
