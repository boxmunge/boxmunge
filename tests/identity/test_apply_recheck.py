# SPDX-License-Identifier: Apache-2.0
"""`upgrade --apply` runs a failed identity job once more. The whole hop, through the
upgrade shim, is tests/shim/test_identity_recheck.sh."""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from boxmunge.commands import upgrade_cmd
from boxmunge.identity import apply_recheck, gate_probe
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup_state import STATE, empty_state
from boxmunge.identity.backup_store import AgeCipher, Store
from boxmunge.identity.gate_probe_checks import Problem
from boxmunge.identity.idp_starting import START_UP_WAIT, StartUpStopped, StillStarting
from boxmunge.identity.service import JOURNAL_UNIT, PROBE_UNIT
from boxmunge.paths import BoxPaths

IMAGE = "docker.io/library/caddy@sha256:" + "1" * 64
DOWN = [Problem("gate", "gate check: realm shop answered 503.")]
EXPORT = {"realm": None, "message": "journal.export failed: no answer"}


class Systemd:
    """Units run at once; `outcomes` says what each start does."""

    def __init__(self):
        self.waits = []
        self.calls, self.enabled, self.running, self.on_start = [], True, set(), {}

    def __call__(self, *args, timeout=30):
        self.calls.append(args)
        if args[0] == "is-enabled":
            return SimpleNamespace(returncode=0 if self.enabled else 1, stdout="")
        if args[0] == "is-active":
            return SimpleNamespace(returncode=3, stdout="activating\n" if args[1] in self.running else "inactive\n")
        if args[0] == "start":
            self.on_start.get(args[1], lambda: None)()
        return SimpleNamespace(returncode=0, stdout="")

    @property
    def started(self):
        return [a[1] for a in self.calls if a[0] == "start"]


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    for directory in (paths.config, paths.state, paths.logs, tmp_path / "identity"):
        directory.mkdir(parents=True, exist_ok=True)
    return paths


@pytest.fixture
def systemd(monkeypatch):
    fake = Systemd()
    monkeypatch.setattr(apply_recheck, "_systemctl", fake)
    monkeypatch.setattr(apply_recheck, "wait_until_started", lambda idp, wait, **kw: (
        fake.waits.append((wait, kw)), fake.calls.append(("waited",))))
    return fake


def journal(paths, **over):
    store = Store(paths, AgeCipher(paths))
    with store.lock(0, "the test"):
        store.write_json(STATE, {**empty_state(), **over})


def test_a_box_without_identity_asks_systemd_nothing(tmp_path, systemd):
    apply_recheck.repeat_failed(BoxPaths(tmp_path))
    assert systemd.calls == []


def test_nothing_is_run_without_a_recorded_failure(box, systemd):
    apply_recheck.repeat_failed(box)                    # neither job ever ran
    gate_probe.record(box, IMAGE, [])
    journal(box, sync_error="the remote is away")       # a warning in health, never an error
    apply_recheck.repeat_failed(box)
    assert systemd.calls == []


def test_a_failed_probe_runs_once_after_the_service_is_up(box, systemd, capsys):
    gate_probe.record(box, IMAGE, DOWN)
    systemd.on_start[PROBE_UNIT] = lambda: gate_probe.record(box, IMAGE, [])
    apply_recheck.repeat_failed(box)
    assert systemd.calls[1:] == [("waited",), ("is-active", PROBE_UNIT), ("reset-failed", PROBE_UNIT),
                                 ("start", PROBE_UNIT)]
    assert systemd.waits == [(START_UP_WAIT, {"realm_wait": START_UP_WAIT})]    # one realm may be what failed
    assert gate_probe.last_result(box)["ok"] and "The identity gate probe passes now." in capsys.readouterr().out


@pytest.mark.parametrize("key", ["failures", "errors"])
def test_a_failed_journal_run_runs_once_more(box, systemd, key):
    journal(box, **{key: [EXPORT]})
    systemd.on_start[JOURNAL_UNIT] = lambda: journal(box)
    apply_recheck.repeat_failed(box)
    assert systemd.started == [JOURNAL_UNIT] and apply_recheck.journal_failure(box) is None


def test_a_job_that_fails_again_keeps_its_failure_and_is_not_run_a_third_time(box, systemd, capsys):
    gate_probe.record(box, IMAGE, DOWN)
    journal(box, failures=[EXPORT])
    systemd.on_start[PROBE_UNIT] = lambda: gate_probe.record(box, IMAGE, DOWN)
    apply_recheck.repeat_failed(box)
    assert systemd.started == [PROBE_UNIT, JOURNAL_UNIT]
    assert not gate_probe.last_result(box)["ok"]
    out = capsys.readouterr().out
    assert "still has a failure on record: gate check: realm shop answered 503." in out
    assert "still has a failure on record: journal.export failed: no answer" in out


def test_a_run_in_progress_is_waited_for_and_does_not_count_as_the_repeat(box, systemd):
    gate_probe.record(box, IMAGE, DOWN)
    systemd.running.add(PROBE_UNIT)
    apply_recheck.repeat_failed(box)
    assert systemd.started == [PROBE_UNIT, PROBE_UNIT]


def test_a_run_that_does_not_end_is_left_and_the_failure_stands(box, systemd, capsys):
    def slow():
        raise subprocess.TimeoutExpired("systemctl", 300)

    gate_probe.record(box, IMAGE, DOWN)
    systemd.on_start[PROBE_UNIT] = slow
    apply_recheck.repeat_failed(box)
    assert not gate_probe.last_result(box)["ok"]
    out = capsys.readouterr().out
    assert f"still has a failure on record (the repeat had not ended when this job's 300 s were over; journalctl -u {PROBE_UNIT})" in out


def test_time_that_went_on_an_earlier_run_is_not_put_down_to_the_repeat(box, systemd, capsys):
    def slow():
        raise subprocess.TimeoutExpired("systemctl", 300)

    gate_probe.record(box, IMAGE, DOWN)
    systemd.running.add(PROBE_UNIT)
    systemd.on_start[PROBE_UNIT] = slow
    apply_recheck.repeat_failed(box)
    out = capsys.readouterr().out
    assert systemd.started == [PROBE_UNIT] and "the repeat" not in out
    assert "was not retried, so its failure stays on record (a run that had begun before had not ended when" in out


def test_a_probe_that_recorded_nothing_new_was_not_retried(box, systemd, capsys):
    """It leaves realms out whose restore is not finished, and records a pass nowhere then."""
    gate_probe.record(box, IMAGE, DOWN)
    apply_recheck.repeat_failed(box)
    assert "gate probe was not retried, so its failure stays on record: gate check" in capsys.readouterr().out


def test_the_two_starts_of_one_job_share_one_limit(box, monkeypatch):
    now, limits = [0.0], []

    def systemctl(*args, timeout=30):
        if args[0] == "start":
            limits.append(timeout)
            now[0] += 200
        return SimpleNamespace(returncode=0, stdout="activating")

    monkeypatch.setattr(apply_recheck, "_systemctl", systemctl)
    monkeypatch.setattr(apply_recheck.time, "monotonic", lambda: now[0])
    assert apply_recheck._run_unit(PROBE_UNIT) is None
    assert limits == [300, 100]


@pytest.mark.parametrize("problem, says", [
    (StillStarting("health", 180), "start-up work after 180 s"),
    (StartUpStopped("health", IdentityRefusal("connect", "internal", None, "No answer.", "Check it.")),
     "stopped answering during its start-up work")])
def test_a_service_that_stays_starting_does_not_stop_the_repeat(box, systemd, monkeypatch, capsys, problem, says):
    def still(*a, **kw):
        raise problem

    monkeypatch.setattr(apply_recheck, "wait_until_started", still)
    gate_probe.record(box, IMAGE, DOWN)
    apply_recheck.repeat_failed(box)
    assert systemd.started == [PROBE_UNIT] and says in capsys.readouterr().out


def test_nothing_runs_while_the_identity_service_is_disabled(box, systemd):
    gate_probe.record(box, IMAGE, DOWN)
    systemd.enabled = False
    apply_recheck.repeat_failed(box)
    assert systemd.started == []


def test_a_problem_here_never_fails_the_apply(box, systemd, monkeypatch, capsys, fake_timers):
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    monkeypatch.setattr(upgrade_cmd, "_update_dashboard", lambda paths: None)
    gate_probe.state_path(box).write_text("{")
    assert upgrade_cmd._start_timers(box, 6, 6) == 0
    assert "the failed identity jobs were not run again" in capsys.readouterr().err
    assert fake_timers.events == ["timers restarted"] and systemd.started == []
