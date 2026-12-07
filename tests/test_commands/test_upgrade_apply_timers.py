# SPDX-License-Identifier: Apache-2.0
"""`upgrade --apply` starts the boxmunge timers last, on the new release's
code, after every project restart; and a project another operation holds is
waited for, then reported loudly, not only logged.

Under the upgrade shim, bootstrap/systemd-units.sh only enables the timers
(tests/test_systemd_units_script.py): started before the swap, a new
Persistent= timer fired at once on the previous release's code, and its
maintenance run held project locks the apply then skipped."""
from __future__ import annotations

import subprocess
import threading
import time
from unittest.mock import patch

import pytest

from boxmunge import fileutil, upgrade_exclusions
from boxmunge.commands.upgrade_cmd import _run_apply
from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
from boxmunge.fileutil import project_lock
from boxmunge.upgrade_exclusions import Exclusions
from boxmunge.userns.daemon_ctl import ControlError


def _apply(paths, events: list[str], restart: Restart | None = None,
           excluded: Exclusions | None = None) -> int:
    def restarted(p, *, refused, excluded):
        events.append("projects restarted")
        return restart or Restart()
    with patch("boxmunge.commands.upgrade_cmd.apply_projects",
               return_value=(ManifestMigration(), Regeneration(), excluded or Exclusions())), \
            patch("boxmunge.commands.upgrade_cmd.notify_exclusions"), \
            patch("boxmunge.commands.upgrade_cmd.notify_locked_skips"), \
            patch("boxmunge.commands.upgrade_cmd.restart_projects", restarted), \
            patch("boxmunge.commands.upgrade_cmd.caddy_reload"), \
            patch("boxmunge.commands.upgrade_cmd.write_installed_version",
                  lambda *a: events.append("version written")):
        return _run_apply(paths, "0.12.0", "0.12.1")


def test_the_timers_start_last_after_the_project_restarts(paths, fake_timers, capsys) -> None:
    assert _apply(paths, fake_timers.events) == 0
    assert fake_timers.events == ["projects restarted", "version written", "timers restarted"]
    out = capsys.readouterr().out
    assert "[5/5] Starting the boxmunge timers" in out
    assert "boxmunge-maintenance.timer" in out and "boxmunge-jobs.path" in out


@pytest.mark.parametrize("failure", [
    ControlError("systemctl restart failed: test stub"),
    subprocess.TimeoutExpired(["systemctl", "restart"], 300),
], ids=["refused", "timed-out"])
def test_a_failed_timer_start_fails_the_apply_loudly(paths, fake_timers, capsys,
                                                     failure) -> None:
    fake_timers.fail = failure
    assert _apply(paths, fake_timers.events) == 1
    assert "starting the boxmunge timers failed" in capsys.readouterr().err


def test_a_failed_restart_starts_no_timer(paths, fake_timers) -> None:
    assert _apply(paths, fake_timers.events, restart=Restart(failed=["a"])) == 1
    assert "timers restarted" not in fake_timers.events


def test_busy_projects_are_the_last_word_of_the_apply(paths, fake_timers, capsys) -> None:
    excluded = Exclusions(busy=["held"])
    assert _apply(paths, fake_timers.events, restart=Restart(skipped_locked=["late"]),
                  excluded=excluded) == 0
    err = capsys.readouterr().err
    assert "WARNING: Skipped (busy" in err and "WARNING: Skipped (locked): late" in err
    last = err.strip().splitlines()[-1]
    assert last.startswith("WARNING: 2 project(s) were busy") and "held, late" in last


def _deployed(paths) -> None:
    from boxmunge.commands.deploy import run_deploy
    from boxmunge.project_registry import add_project
    from tests.bundle_helpers import place_bundle
    from tests.stage_helpers import V1
    from tests.txn_helpers import docker_off
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0


@pytest.fixture
def quick_wait(monkeypatch) -> None:
    monkeypatch.setattr(upgrade_exclusions, "BUSY_WAIT_SECONDS", 2)
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.02)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 4242: boxmunge backup")


def test_a_project_released_within_the_wait_is_applied(paths, quick_wait, capsys) -> None:
    _deployed(paths)
    held, release = threading.Event(), threading.Event()

    def hold() -> None:
        with project_lock("myapp", paths):
            held.set()
            release.wait(5)
    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    threading.Timer(0.2, release.set).start()
    started = time.monotonic()
    _m, regen, excluded = upgrade_exclusions.apply_projects(paths)
    holder.join()
    assert excluded.busy == [] and regen.processed == ["myapp"]
    assert time.monotonic() - started < 2
    assert "myapp is busy (held by pid 4242: boxmunge backup)" in capsys.readouterr().out


def test_time_spent_applying_does_not_use_up_the_busy_wait(paths, quick_wait, tmp_path,
                                                          monkeypatch) -> None:
    """The budget is for waiting: a slow project early in the loop leaves a
    busy one later its whole wait."""
    monkeypatch.setattr(upgrade_exclusions, "BUSY_WAIT_SECONDS", 0.4)
    dirs = [tmp_path / "aaa", tmp_path / "zzz"]
    held, release = threading.Event(), threading.Event()
    applied = []

    def hold() -> None:
        with project_lock("zzz", paths):
            held.set()
            release.wait(5)

    def slow_apply(p, project_dir, migration, regen) -> None:
        if project_dir.name == "aaa":
            time.sleep(0.6)  # longer than the whole budget
            threading.Timer(0.15, release.set).start()
        applied.append(project_dir.name)
    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    with patch.object(upgrade_exclusions, "_project_dirs", lambda p: iter(dirs)), \
            patch.object(upgrade_exclusions, "exclusion", lambda p, n: None), \
            patch.object(upgrade_exclusions, "_apply_locked", slow_apply):
        _m, _regen, excluded = upgrade_exclusions.apply_projects(paths)
    holder.join()
    assert excluded.busy == [] and applied == ["aaa", "zzz"]


def test_the_log_bounds_are_applied_before_the_timers_and_never_fail_it(
        paths, fake_timers, capsys, monkeypatch) -> None:
    """A changed logging.max_age takes effect at the upgrade, not a day later;
    a source it cannot bound is a warning, never a rollback."""
    from boxmunge.commands import upgrade_cmd
    from boxmunge.log_bounds.apply import Outcome, SourceResult
    from boxmunge.log_bounds.plan import SourcePlan
    failed = SourceResult(SourcePlan("auditd"), problems=["/etc/audit/auditd.conf is missing"])
    monkeypatch.setattr(upgrade_cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(upgrade_cmd, "run_log_bounds", lambda p: (
        fake_timers.events.append("log bounds"), Outcome("30d", sources=[failed]))[1])
    assert _apply(paths, fake_timers.events) == 0
    assert fake_timers.events[-2:] == ["log bounds", "timers restarted"]
    captured = capsys.readouterr()
    assert "[4/5] Applying log retention bounds" in captured.out
    assert "auditd.conf is missing" in captured.err and "WARNING" in captured.err
