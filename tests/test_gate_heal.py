# SPDX-License-Identifier: Apache-2.0
"""Root's repair of an enabled boxmunge-gate.service that is down (gate_heal)."""
import contextlib
import os

import pytest

from boxmunge import gate_heal
from boxmunge.health_checks.gate import _missing

UNIT = "boxmunge-gate.service"


@pytest.fixture
def box(paths, monkeypatch):
    monkeypatch.setattr("boxmunge.heal_tries.get_release_semver", lambda: "0.14.1")
    monkeypatch.setattr("boxmunge.root_record.dir_ok",
                        lambda paths, create, what: paths.upgrade_root.mkdir(exist_ok=True) or True)
    monkeypatch.setattr("boxmunge.health_checks.gate.boot_elapsed", lambda: 3600.0)
    monkeypatch.setattr(gate_heal, "root_lock_bounded", lambda *a: contextlib.nullcontext())
    (paths.config / "ui.json").touch()
    b = type("Box", (), {"gate": "inactive", "docker": "active", "job": "", "enabled": True,
                         "start_works": True, "calls": []})()

    def systemctl(*a):
        b.calls.append(a)
        rc = 0
        if a[0] == "is-enabled":
            rc = 0 if b.enabled else 1
        elif a[0] == "start":
            b.gate = "active" if b.start_works else "failed"
            rc = 0 if b.start_works else 1
        return type("R", (), {"returncode": rc})()

    monkeypatch.setattr(gate_heal, "_systemctl", systemctl)
    b.show = lambda: {UNIT: {"ActiveState": b.gate, "Job": b.job}, "docker.service": {"ActiveState": b.docker}}
    b.starts = lambda: [c for c in b.calls if c[0] == "start"]
    return b


def test_enabled_gate_that_is_down_is_started(paths, box):
    gate_heal.heal(paths, show=box.show)
    assert box.starts() == [("start", UNIT)] and box.gate == "active" and gate_heal.failures(paths) == 0


def test_disabled_gate_is_left_off(paths, box):
    box.enabled = False
    gate_heal.heal(paths, show=box.show)
    assert not box.starts() and box.gate == "inactive"


def test_ui_not_set_up_is_left_alone(paths, box):
    (paths.config / "ui.json").unlink()
    gate_heal.heal(paths, show=box.show)
    assert not box.calls


def test_docker_down_uses_no_try(paths, box):
    box.docker, box.start_works = "inactive", False
    for _ in range(5):
        gate_heal.heal(paths, show=box.show)
    assert not box.starts() and gate_heal.failures(paths) == 0


@pytest.mark.parametrize("state, job", [("activating", ""), ("deactivating", ""), ("inactive", "123")])
def test_a_start_or_stop_in_progress_uses_no_try(paths, box, state, job):
    box.gate, box.job, box.start_works = state, job, False
    gate_heal.heal(paths, show=box.show)
    assert not box.starts() and gate_heal.failures(paths) == 0


def test_boot_grace_uses_no_try(paths, box, monkeypatch):
    monkeypatch.setattr("boxmunge.health_checks.gate.boot_elapsed", lambda: 10.0)
    box.start_works = False
    gate_heal.heal(paths, show=box.show)
    assert not box.starts() and gate_heal.failures(paths) == 0


def test_upgrade_or_ui_command_holding_the_lock_uses_no_try(paths, box, monkeypatch):
    def busy(*a):
        raise gate_heal.LockBusy("upgrade.lock")
    monkeypatch.setattr(gate_heal, "root_lock_bounded", busy)
    gate_heal.heal(paths, show=box.show)
    assert not box.starts() and gate_heal.failures(paths) == 0


def test_three_tries_per_release_then_stops_and_a_new_release_tries_again(paths, box, monkeypatch):
    box.start_works = False
    for expected in (1, 2, 3):
        gate_heal.heal(paths, show=box.show)
        assert gate_heal.failures(paths) == expected
    box.calls.clear()
    gate_heal.heal(paths, show=box.show)
    assert not box.starts() and gate_heal.gave_up(paths)
    monkeypatch.setattr("boxmunge.heal_tries.get_release_semver", lambda: "0.14.2")
    box.start_works = True
    gate_heal.heal(paths, show=box.show)
    assert gate_heal.failures(paths) == 0 and box.gate == "active"


@pytest.fixture(params=[0, 1000], ids=["root", "non-root"])
def row(request, paths, box, monkeypatch):
    """The missing-container row for the box's current state, as root or not."""
    monkeypatch.setattr(os, "geteuid", lambda: request.param)
    monkeypatch.setattr(gate_heal, "failures", lambda p: box.failed)
    box.failed = 1
    return lambda show=None: _missing(paths, show=show or box.show)


def test_row_says_a_repair_is_tried_then_gives_the_command_when_tries_are_used_up(paths, box, row):
    text = row()
    root = os.geteuid() == 0
    assert ("is starting it again every 5 minutes" if root else "reports whether it is restarting it") in text
    assert ("sudo systemctl restart" not in text) == root
    box.failed = 3
    if root:
        text = row()
        assert "stopped trying" in text and "sudo systemctl restart boxmunge-gate.service" in text


def test_row_for_an_active_unit_without_its_container_promises_no_repair(box, row):
    box.gate = "active"
    text = row()
    assert "Root's health check" not in text and "Stopping Docker" not in text
    assert "sudo systemctl restart boxmunge-gate.service" in text


def test_row_for_a_disabled_unit_promises_no_repair(box, row):
    box.enabled = False
    text = row()
    assert "Root's health check" not in text and "sudo systemctl restart boxmunge-gate.service" in text


def test_row_with_an_unreadable_state_gives_the_command(box, row):
    def broken():
        raise gate_heal.ShowFailed("systemctl missing")
    text = row(broken)
    assert "could not be read (systemctl missing)" in text and "Root's health check" not in text
    assert "Stopping Docker" not in text and "sudo systemctl restart boxmunge-gate.service" in text
