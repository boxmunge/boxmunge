# SPDX-License-Identifier: Apache-2.0
"""A box on a pre-release gets no automatic updates: health (and status)
warn while config/version holds one, and auto-update alerts once per
pre-release installed."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from boxmunge.health_checks.platform_updates import check_platform_updates
from boxmunge.prerelease_notice import alert_prerelease_once, running_prerelease
from boxmunge.version import write_installed_version

NOTIFY = "boxmunge.prerelease_notice.notify"


@pytest.fixture
def box(paths):
    paths.config_file.write_text("hostname: t\n")
    return paths


def _on(box, version: str):
    write_installed_version(box, version, "abc1234")
    return box


def test_health_warns_on_a_pre_release_naming_the_way_out(box):
    check = check_platform_updates(_on(box, "0.12.0-rc.1"))
    assert check.status == "warn"
    assert "pre-release 0.12.0-rc.1" in check.detail and "no automatic updates" in check.detail
    assert "upgrade --target 0.12.0" in check.detail and "force-target" in check.detail


def test_health_says_nothing_of_it_on_a_release(box):
    check = check_platform_updates(_on(box, "0.12.0"))
    assert "pre-release" not in check.detail
    assert running_prerelease(box) is None


def test_auto_update_alerts_once_per_pre_release(box):
    notify = MagicMock(return_value=True)
    with patch(NOTIFY, notify):
        assert alert_prerelease_once(_on(box, "0.12.0-rc.1")) is True
        assert alert_prerelease_once(box) is True
        assert notify.call_count == 1
        title, body = notify.call_args.args[1:3]
        assert "0.12.0-rc.1" in title and "upgrade --target 0.12.0" in body
        alert_prerelease_once(_on(box, "0.12.0-rc.2"))
        assert notify.call_count == 2
        assert alert_prerelease_once(_on(box, "0.12.0")) is False
        assert notify.call_count == 2


def test_an_undelivered_alert_is_tried_again(box):
    notify = MagicMock(return_value=False)
    with patch(NOTIFY, notify):
        alert_prerelease_once(_on(box, "0.12.0-rc.1"))
        alert_prerelease_once(box)
    assert notify.call_count == 2


def test_auto_update_runs_the_alert(box):
    from boxmunge.commands import auto_update_cmd
    with patch("boxmunge.prerelease_notice.alert_prerelease_once") as alert, \
            patch("boxmunge.os_update_alert.record_os_updates"), \
            patch("boxmunge.os_updates.inspect_os_updates"), \
            patch.object(auto_update_cmd, "load_for_job", side_effect=auto_update_cmd.ConfigError("x")):
        assert auto_update_cmd.run_auto_update(_on(box, "0.12.0-rc.1")) == 1
    alert.assert_called_once()


def test_auto_update_on_a_prerelease_skips_and_succeeds(box, capsys):
    from boxmunge.commands import auto_update_cmd
    with patch("boxmunge.prerelease_notice.notify", return_value=True), \
            patch("boxmunge.os_update_alert.record_os_updates"), \
            patch("boxmunge.os_updates.inspect_os_updates"), \
            patch.object(auto_update_cmd, "load_for_job", return_value={"version_check": {"enabled": True}}), \
            patch("boxmunge.upgrade_discovery.discover_update") as discover:
        assert auto_update_cmd.run_auto_update(_on(box, "0.12.0-rc.1")) == 0
    discover.assert_not_called()
    assert "Skipped: this box runs a pre-release" in capsys.readouterr().out


@pytest.mark.parametrize("broken", ["notify", "atomic_write_text"])
def test_an_alert_that_fails_does_not_move_a_pre_release(box, capsys, broken):
    from boxmunge.commands import auto_update_cmd
    with patch("boxmunge.prerelease_notice.notify", return_value=True), \
            patch(f"boxmunge.prerelease_notice.{broken}", side_effect=OSError("disk full")), \
            patch("boxmunge.os_update_alert.record_os_updates"), \
            patch("boxmunge.os_updates.inspect_os_updates"), \
            patch.object(auto_update_cmd, "load_for_job", return_value={"version_check": {"enabled": True}}), \
            patch("os.execvp") as install, patch("boxmunge.upgrade_discovery.discover_update") as discover:
        assert auto_update_cmd.run_auto_update(_on(box, "0.12.0-rc.1")) == 0
    discover.assert_not_called()
    install.assert_not_called()
    assert "Cannot record the alert about a pre-release: disk full" in capsys.readouterr().err


def test_a_version_that_cannot_be_read_ends_the_run_before_anything_is_installed(box):
    from boxmunge.commands import auto_update_cmd
    with patch("boxmunge.prerelease_notice.read_installed_version", side_effect=OSError("I/O error")), \
            patch("boxmunge.os_update_alert.record_os_updates"), \
            patch("boxmunge.os_updates.inspect_os_updates"), \
            patch("os.execvp") as install, patch("boxmunge.upgrade_discovery.discover_update") as discover, \
            pytest.raises(OSError, match="I/O error"):
        auto_update_cmd.run_auto_update(_on(box, "0.12.0-rc.1"))
    discover.assert_not_called()
    install.assert_not_called()
