# SPDX-License-Identifier: Apache-2.0
"""_aide-rebaseline beside the upgrade that started it: AIDE's check starts once
the upgrade lock is free, and a verdict counts only for the release that is live."""
from __future__ import annotations

import fcntl
import json
import sys

import pytest

from boxmunge import aide_rebaseline, lock_holder
from boxmunge.commands import aide_rebaseline_cmd as command

GEN = aide_rebaseline.GENERATION


@pytest.fixture
def job(paths, monkeypatch):
    """The command on an upgraded box: slot b runs it and is live. `job.holders`
    are the answers of /proc/locks, one per look, None ever after."""
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    slots = {name: paths.root / name for name in ("env-a", "env-b")}
    for slot in slots.values():
        slot.mkdir()

    class Job:
        holders: list = []
        ran = slept = now = 0
        during = staticmethod(lambda: None)
        waiting = staticmethod(lambda: None)

        def go_live(self, slot):
            link = paths.root / "env-active"
            link.unlink(missing_ok=True)
            link.symlink_to(slots[slot])

        def marker(self):
            return paths.aide_rules_written.read_text() if paths.aide_rules_written.exists() else None

        def record(self):
            return json.loads(paths.aide_rebaseline.read_text()) if paths.aide_rebaseline.exists() else None

    job = Job()
    job.go_live("env-b")

    def rebaseline(paths, root):
        job.ran += 1
        job.during()
        return "rebuilt", "m"

    def sleep(seconds):
        job.slept += 1
        job.now += seconds
        job.waiting()
    monkeypatch.setattr(sys, "prefix", str(slots["env-b"]))
    monkeypatch.setattr(command, "BoxPaths", lambda: paths)
    monkeypatch.setattr(command, "running_as_root", lambda: True)
    monkeypatch.setattr(command, "rebaseline", rebaseline)
    monkeypatch.setattr(command, "lock_holder", lambda path: job.holders.pop(0) if job.holders else None)
    monkeypatch.setattr(command.time, "monotonic", lambda: job.now)
    monkeypatch.setattr(command.time, "sleep", sleep)
    return job


def test_without_a_lock_file_it_starts_at_once_and_makes_none(paths, job, monkeypatch) -> None:
    monkeypatch.setattr(command, "lock_holder", lock_holder.lock_holder)   # it would raise
    command.cmd_aide_rebaseline([])
    assert job.ran == 1 and job.slept == 0 and job.marker() == f"{GEN}\n"
    assert not paths.upgrade_lock.exists()


def test_a_lock_nobody_holds_is_no_reason_to_wait(paths, job) -> None:
    paths.upgrade_lock.touch()
    command.cmd_aide_rebaseline([])
    assert job.ran == 1 and job.slept == 0 and job.marker() == f"{GEN}\n"


def test_it_starts_when_the_lock_is_released(paths, job) -> None:
    paths.upgrade_lock.touch()
    job.holders = ["pid 7: boxmunge-upgrade"] * 3
    job.waiting = lambda: pytest.fail("AIDE ran under the lock") if job.ran else None
    command.cmd_aide_rebaseline([])
    assert job.ran == 1 and job.slept == 3 and job.marker() == f"{GEN}\n"


def test_a_lock_held_past_the_limit_fails_and_leaves_no_marker(paths, job, monkeypatch, capsys) -> None:
    paths.upgrade_lock.touch()
    monkeypatch.setattr(command, "lock_holder", lambda path: "pid 7: boxmunge-upgrade")
    with pytest.raises(SystemExit) as stopped:
        command.cmd_aide_rebaseline([])
    assert stopped.value.code == 1 and job.ran == 0 and job.marker() is None
    assert job.now == command.LOCK_WAIT_SECS
    assert job.record()["status"] == "failed"
    assert "still held after 3 hours (pid 7: boxmunge-upgrade)" in job.record()["message"]
    assert "still held" in capsys.readouterr().err


def test_an_upgrade_rolled_back_while_it_waits_is_not_followed_by_a_rebuild(paths, job, capsys) -> None:
    paths.upgrade_lock.touch()
    job.holders = ["pid 7"]
    job.waiting = lambda: job.go_live("env-a")
    command.cmd_aide_rebaseline([])
    assert job.ran == 0 and job.marker() is None and job.record() is None
    assert "not the live one" in capsys.readouterr().out


def test_a_rollback_that_begins_while_aide_runs_leaves_no_marker(paths, job) -> None:
    """The marker waits for the end of the rollback, which removes it before it swaps."""
    paths.upgrade_lock.touch()
    job.during = lambda: job.holders.append("pid 8")
    job.waiting = lambda: job.go_live("env-a")
    command.cmd_aide_rebaseline([])
    assert job.ran == 1 and job.slept == 1 and job.marker() is None


def test_waiting_never_takes_the_lock(paths, job) -> None:
    paths.upgrade_lock.touch()
    job.holders = ["pid 7"]

    def others_can_take_it():
        with paths.upgrade_lock.open() as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    job.waiting = job.during = others_can_take_it
    command.cmd_aide_rebaseline([])
    assert job.slept == 1 and job.marker() == f"{GEN}\n"


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/locks")
def test_a_real_lock_is_seen(paths, job, monkeypatch) -> None:
    monkeypatch.setattr(command, "lock_holder", lock_holder.lock_holder)
    lock = paths.upgrade_lock.open("w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    job.waiting = lock.close
    command.cmd_aide_rebaseline([])
    assert job.slept == 1 and job.ran == 1


def test_the_limit_is_above_the_shims_own() -> None:
    import re
    from tests.test_memory_tuning_static import BOOTSTRAP
    shim = BOOTSTRAP.parent / "scripts" / "boxmunge-upgrade.d"
    text = "\n".join(path.read_text() for path in shim.glob("*.sh"))
    [gate] = re.findall(r"JOBS_GATE_WAIT_SECS=\D*(\d+)", text)
    [ticks] = re.findall(r"LOCK_SKIPS_ALERT=\D*(\d+)", text)
    assert command.LOCK_WAIT_SECS >= 2 * max(int(gate), int(ticks) * 300)
