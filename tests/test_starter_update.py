# SPDX-License-Identifier: Apache-2.0
"""A platform upgrade, rollback or health tick brings the platform-pinned
dashboard starter to the running release's version, and never fails the
upgrade when it cannot."""
import os
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import starter_update, ui_config, ui_enable
from boxmunge.commands import check_all, ui_cmd, upgrade_cmd
from boxmunge.health_checks.dashboard_version import check_dashboard_version
from boxmunge.plugin_store import PluginStore
from tests.readiness_helpers import tree_state
from tests import test_ui_enable as ui_tests

pytestmark = pytest.mark.usefixtures("owner_session")

HOST, PIN = ui_tests.HOST, ui_tests.PIN
box, published = ui_tests.box, ui_tests.published   # the ui enable fixtures
NEW = replace(PIN, version="1.2.4")
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def enabled(box, published, monkeypatch, capsys):
    """ui enable installed the starter at PIN; the box then runs NEW."""
    ui_cmd.run(["enable", HOST], box)
    capsys.readouterr()
    published[0].calls.clear()
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", NEW)
    return published[0]


def _entry(box):
    return PluginStore(box, owner=os.getuid()).entries()["dashboard"]


def _untouched(box):
    """DNS, auth host, consent and grants: what the update must not change."""
    return {"auth": ui_config.read(box), "consent": box.access_file.read_bytes(),
            "ceremonies": (box.config / "ui-state" / "ui-ceremonies.json").read_bytes(),
            "grant": {k: _entry(box)[k] for k in ("grant", "host", "uid")}}


def test_platform_pinned_old_starter_is_reinstalled_at_the_running_version(box, enabled, monkeypatch):
    monkeypatch.setattr(ui_enable, "_dns", lambda *a: pytest.fail("the update must not check DNS"))
    probed = []
    monkeypatch.setattr(ui_enable, "probe_starter_registry", probed.append)
    before = _untouched(box)
    outcome = starter_update.update(box)
    assert outcome == starter_update.Outcome("updated", "Dashboard updated from 1.2.3 to 1.2.4.")
    entry = _entry(box)
    assert entry["phase"] == "active" and entry["release"]["version"] == "1.2.4"
    assert probed == ["1.2.4"] and "activate" in enabled.calls
    assert _untouched(box) == before
    assert check_dashboard_version(box).status == "ok"


def test_matching_version_is_a_no_op(box, enabled, monkeypatch):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", PIN)
    monkeypatch.setattr(ui_enable, "probe_starter_registry", lambda v: pytest.fail("no probe when current"))
    state = tree_state(box.root)
    assert starter_update.update(box) == starter_update.Outcome("current", None)
    starter_update.tick(box, NOW)
    assert tree_state(box.root) == state and enabled.calls == []


@pytest.mark.parametrize("other", [replace(NEW, publisher_subject="^someone-else$"),
                                   replace(NEW, image_reference="registry.example.com/plugins/other")])
def test_foreign_pinned_starter_is_left_alone_with_one_info_line(box, enabled, monkeypatch, other):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", other)
    state = tree_state(box.root)
    outcome = starter_update.update(box)
    assert outcome.status == "skipped" and outcome.line.startswith("INFO: Dashboard dashboard left as it is")
    assert "not the dashboard boxmunge publishes" in outcome.line
    starter_update.tick(box, NOW)
    assert tree_state(box.root) == state and enabled.calls == []
    assert check_dashboard_version(box).status == "ok"


def test_no_starter_installed_says_nothing(box, published, monkeypatch):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", NEW)
    assert starter_update.update(box) == starter_update.Outcome("skipped", None)
    starter_update.tick(box, NOW)
    assert published[0].calls == []
    assert check_dashboard_version(box).status == "ok"


def test_fallback_release_is_skipped_with_info(box, enabled, monkeypatch):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", None)
    state = tree_state(box.root)
    outcome = starter_update.update(box)
    assert outcome.status == "skipped"
    assert outcome.line == ("INFO: Dashboard dashboard left as it is: this build is a development "
                            "version with no published dashboard image.")
    starter_update.tick(box, NOW)
    assert tree_state(box.root) == state and enabled.calls == []


def _apply_last_step(box, monkeypatch):
    """upgrade --apply's last step with the services stubbed out."""
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    monkeypatch.setattr("boxmunge.platform_services.restart", lambda *a, **kw: None)
    monkeypatch.setattr(upgrade_cmd, "SystemdTimers",
                        lambda: type("T", (), {"restart_enabled": lambda self: (["boxmunge-health.timer"], [])})())
    return upgrade_cmd._start_timers(box, 6, 6)


def test_install_failure_leaves_the_upgrade_succeeding_and_health_warns(box, enabled, monkeypatch, capsys):
    enabled.fail = "artifact"
    assert _apply_last_step(box, monkeypatch) == 0
    out, err = capsys.readouterr()
    assert "Started: boxmunge-health.timer" in out and "Dashboard" not in out
    lines = [l for l in err.splitlines() if "Dashboard" in l]
    assert len(lines) == 1, err
    [line] = lines
    assert "WARNING dashboard-update Dashboard update from 1.2.3 to 1.2.4 failed: injected artifact." in line
    assert "The platform upgrade goes on; boxmunge retries it automatically from" in line
    assert "sudo" not in line
    entry = _entry(box)
    assert entry["phase"] == "active" and entry["release"]["version"] == "1.2.3"
    health = check_dashboard_version(box)
    assert health.status == "warn"
    assert "is at 1.2.3 and this release ships 1.2.4" in health.detail
    assert "The last automatic update failed: injected artifact" in health.detail
    assert "retries it automatically at the first health tick after" in health.detail
    assert "sudo" not in health.detail
    record = starter_update.read_record(box)
    assert record["version"] == "1.2.4" and record["from"] == "1.2.3"


def test_health_tick_waits_out_the_retry_then_updates(box, enabled, monkeypatch, capsys):
    enabled.fail = "artifact"
    starter_update.update(box, NOW)
    enabled.calls.clear()
    enabled.fail = None
    starter_update.tick(box, NOW + timedelta(minutes=30))
    assert enabled.calls == [] and starter_update.read_record(box)
    starter_update.tick(box, NOW + starter_update.RETRY)
    assert "dashboard-update Dashboard updated from 1.2.3 to 1.2.4." in capsys.readouterr().err
    assert _entry(box)["release"]["version"] == "1.2.4"
    assert starter_update.read_record(box) == {}
    assert check_dashboard_version(box).status == "ok"


def _fail_provision(backend, monkeypatch, times):
    """The new version fails after registration `times` times."""
    real, left = backend.provision, [times]
    def provision(name, entry, manifest):
        if left[0]:
            left[0] -= 1
            backend.calls.append("provision")
            raise OSError("injected provision")
        return real(name, entry, manifest)
    monkeypatch.setattr(backend, "provision", provision)


def _on_probation(monkeypatch):
    def refuse(paths):
        raise ValueError("The platform upgrade is still under health checks.")
    monkeypatch.setattr("boxmunge.plugin_store.require_stable_platform", refuse)
    monkeypatch.setattr("boxmunge.plugin_lifecycle.require_stable_platform", refuse)


def test_a_post_registration_failure_puts_the_previous_version_back(box, enabled, monkeypatch, capsys):
    _fail_provision(enabled, monkeypatch, 1)
    before = _untouched(box)
    assert starter_update.update(box, NOW).status == "failed"
    entry = _entry(box)
    assert entry["phase"] == "active" and entry["release"]["version"] == "1.2.3"
    assert _untouched(box) == before
    err = capsys.readouterr().err
    assert "failed: injected provision; 1.2.3 was put back and keeps running." in err
    assert f"from 13:00 UTC {starter_update.AFTER_PROBATION}." in err
    health = check_dashboard_version(box)
    assert health.status == "warn" and "is at 1.2.3 and this release ships 1.2.4" in health.detail
    assert f"after 2026-12-18 13:00 UTC {starter_update.AFTER_PROBATION};" in health.detail
    # A running dashboard waits out probation; afterwards the tick updates it.
    with monkeypatch.context() as probation:
        _on_probation(probation)
        starter_update.tick(box, NOW + starter_update.RETRY)
    assert _entry(box)["release"]["version"] == "1.2.3"
    starter_update.tick(box, NOW + starter_update.RETRY)
    assert _entry(box)["release"]["version"] == "1.2.4" and _entry(box)["phase"] == "active"


def test_a_failed_dashboard_is_retried_during_probation(box, enabled, monkeypatch, capsys):
    _fail_provision(enabled, monkeypatch, 2)   # the update, then putting 1.2.3 back
    starter_update.update(box, NOW)
    assert "putting 1.2.3 back failed too (injected provision), so the dashboard is down" in capsys.readouterr().err
    assert _entry(box)["phase"] == "failed"
    health = check_dashboard_version(box)
    assert ("Dashboard dashboard is down: its last install (1.2.3) did not finish, and this release "
            "ships 1.2.4") in health.detail
    assert "The last automatic update failed: injected provision; putting 1.2.3 back failed too" in health.detail
    assert "after 2026-12-18 13:00 UTC; nothing needs running by hand" in health.detail
    assert starter_update.AFTER_PROBATION not in health.detail
    _on_probation(monkeypatch)
    starter_update.tick(box, NOW + timedelta(minutes=5))
    assert _entry(box)["phase"] == "failed"   # waits out the hour
    starter_update.tick(box, NOW + starter_update.RETRY)
    assert _entry(box)["phase"] == "active" and _entry(box)["release"]["version"] == "1.2.4"
    assert check_dashboard_version(box).status == "ok"


def test_without_a_record_the_spacing_marker_spaces_retries(box, enabled, monkeypatch, capsys):
    def unwritable(*a):
        raise OSError("read-only")
    monkeypatch.setattr(starter_update, "write_json", unwritable)
    enabled.fail = "artifact"
    starter_update.update(box, NOW)
    assert "the retry record could not be written either (read-only)" in capsys.readouterr().err
    assert starter_update.spacing_path(box).exists()
    enabled.calls.clear()
    starter_update.tick(box, NOW + timedelta(minutes=5))
    assert enabled.calls == []
    starter_update.tick(box, NOW + starter_update.RETRY)
    assert enabled.calls == ["artifact"]


def test_retry_spacing_unavailable_is_logged_once_a_day(box, enabled, monkeypatch, capsys):
    def unwritable(*a):
        raise OSError("read-only")
    monkeypatch.setattr(starter_update, "write_json", unwritable)
    monkeypatch.setattr(starter_update, "write_state", unwritable)
    enabled.fail = "artifact"
    starter_update.update(box, NOW)
    starter_update.update(box, NOW)
    assert capsys.readouterr().err.count("retry spacing unavailable") == 1


def test_a_marker_further_off_than_the_retry_is_ignored(box, enabled):
    from boxmunge.state import write_state
    write_state(starter_update.spacing_path(box), {"next": (NOW + timedelta(days=30)).isoformat()})
    starter_update.tick(box, NOW)
    assert _entry(box)["release"]["version"] == "1.2.4"


def test_health_tick_waits_while_an_upgrade_holds_the_lock(box, enabled):
    from boxmunge.lock_file import root_lock
    with root_lock(box, box.upgrade_lock):
        starter_update.tick(box, NOW)
    assert enabled.calls == [] and _entry(box)["release"]["version"] == "1.2.3"


def test_check_all_runs_the_tick_as_root(box, monkeypatch):
    ticked = []
    monkeypatch.setattr(starter_update, "tick", ticked.append)
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr("boxmunge.backup_adopt.retry_pending", lambda p: None)
    check_all.run_check_all(box, read_only=False)
    assert ticked == [box]


def test_rollback_reapply_brings_the_starter_back_to_its_release(box, enabled, monkeypatch, capsys):
    """A rollback re-runs upgrade --apply on the older release's code: the
    starter that the failed upgrade moved forward returns to that version."""
    starter_update.update(box)
    assert _entry(box)["release"]["version"] == "1.2.4"
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", PIN)   # back on the older release
    assert _apply_last_step(box, monkeypatch) == 0
    assert "  Dashboard updated from 1.2.4 to 1.2.3." in capsys.readouterr().out.splitlines()
    assert _entry(box)["release"]["version"] == "1.2.3"


def test_the_shim_rollback_and_upgrade_both_run_apply_on_the_live_release():
    root = Path(__file__).resolve().parents[1] / "scripts"
    slots = (root / "boxmunge-upgrade.d/slots.sh").read_text()
    rollback = slots[slots.index("complete_rollback() {"):]
    assert rollback.index('swap_to "$prev_slot"') < rollback.index('upgrade --apply')
    assert '"$(active_venv)/bin/boxmunge-server" upgrade --apply' in (root / "boxmunge-upgrade").read_text()


def test_an_unexpected_error_never_fails_the_apply(box, monkeypatch, capsys):
    monkeypatch.setattr(starter_update, "update", lambda p: (_ for _ in ()).throw(RuntimeError("boom")))
    assert _apply_last_step(box, monkeypatch) == 0
    assert "the dashboard update did not run (RuntimeError: boom)" in capsys.readouterr().err


def test_repair_failed_is_refused_for_a_running_starter(box, enabled):
    with pytest.raises(ValueError, match="not a failed install"):
        ui_enable.install_starter(box, NEW, _entry(box)["host"], repair_failed=True)
    assert _entry(box)["phase"] == "active" and _entry(box)["release"]["version"] == "1.2.3"
