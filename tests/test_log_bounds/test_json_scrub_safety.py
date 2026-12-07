# SPDX-License-Identifier: Apache-2.0
"""Blanking a live json-file segment: dockerd keeps appending, may rotate it
by rename, a writer could truncate it, the disk can fill and the run can be
killed at any write. Never a young line lost, never a guess."""
from __future__ import annotations

import errno
import os
import threading
from datetime import timedelta

import pytest

from boxmunge.holds.api import HoldSet
from boxmunge.log_bounds import jsonfile, scrub
from boxmunge.log_bounds.docker_json import plan_containers
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.plan import Limits, Scrub, execute
from tests.test_log_bounds.conftest import NOW, ago
from tests.test_log_bounds.jsonlog import blanked, container, jline, seg

HORIZON = Horizon(timedelta(days=30), NOW)
OLD = b"".join(jline(ago(40 - i / 1000), f"old {i} 192.0.2.{i % 250}") for i in range(400))
YOUNG = jline(ago(2), "young 1") + jline(ago(1), "young 2")


def _plan(layout, host, root, data=OLD + YOUNG, suffix=""):
    host.containers = [container(root, {suffix: data})]
    return plan_containers(layout, host, HORIZON, None, HoldSet(()))


@pytest.fixture
def small_runs(monkeypatch):
    monkeypatch.setattr(jsonfile, "RUN_LIMIT", 2048)


def test_a_concurrent_appender_loses_nothing(layout, host, root, small_runs) -> None:
    plan = _plan(layout, host, root)
    assert len(plan.actions[0].runs) > 10
    appended = [jline(ago(0.01), f"new {i}") for i in range(3000)]
    started = threading.Event()

    def writer() -> None:
        fd = os.open(seg(root), os.O_WRONLY | os.O_APPEND)   # as dockerd before a rotation
        try:
            for i, line in enumerate(appended):
                os.write(fd, line)
                if i == 5:
                    started.set()
        finally:
            os.close(fd)

    t = threading.Thread(target=writer)
    t.start()
    started.wait(5)
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    t.join()
    assert ex.problems == [] and ex.blanked == 400
    assert seg(root).read_bytes() == blanked(OLD) + YOUNG + b"".join(appended)


def test_rotated_by_rename_between_plan_and_blank_is_still_blanked(layout, host,
                                                                   root) -> None:
    plan = _plan(layout, host, root)
    os.rename(seg(root), seg(root, ".1"))                 # dockerd's rotation
    seg(root).write_bytes(jline(ago(0.01)))
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert ex.problems == [] and ex.blanked == 400
    assert seg(root, ".1").read_bytes() == blanked(OLD) + YOUNG
    assert seg(root).read_bytes() == jline(ago(0.01))


def test_changed_bytes_are_left_and_reported(layout, host, root, small_runs) -> None:
    plan = _plan(layout, host, root)
    data = bytearray(seg(root).read_bytes())
    data[5000] = ord("Z")
    seg(root).write_bytes(bytes(data))                   # same inode: written in place
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert len(ex.problems) == 1 and "changed since it was planned" in ex.problems[0]
    after = seg(root).read_bytes()
    assert after[5000:] == bytes(data[5000:]) and after.find(b"{") <= 5000


def test_truncated_in_place_is_left_and_reported(layout, host, root) -> None:
    plan = _plan(layout, host, root)
    new = jline(ago(0.01), "after truncation")
    with open(seg(root), "r+b") as f:                    # max-file 1 rotation, by hand
        f.truncate(0)
        f.write(new)
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert "shrank since it was planned" in ex.problems[0]
    assert seg(root).read_bytes() == new


def test_a_replaced_file_or_new_hard_link_is_not_written(layout, host, root) -> None:
    plan = _plan(layout, host, root)
    os.link(seg(root), root / "copy")
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert "not blanked" in ex.problems[0] and seg(root).read_bytes() == OLD + YOUNG
    os.unlink(root / "copy")
    os.unlink(seg(root))
    other = YOUNG * 400                                   # same name, another file
    seg(root).write_bytes(other)
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    # Linux may give it the same inode number: the bytes check still refuses it.
    assert ex.gone == 1 or "changed since it was planned" in ex.problems[0]
    assert seg(root).read_bytes() == other


def test_too_little_free_space_refuses_before_writing(layout, host, root,
                                                      monkeypatch) -> None:
    plan = _plan(layout, host, root)
    real = os.fstatvfs(os.open(root, os.O_RDONLY))

    class Full:
        f_bavail, f_frsize = 10, real.f_frsize
    monkeypatch.setattr(scrub.os, "fstatvfs", lambda fd: Full)
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert "MiB free" in ex.problems[0] and seg(root).read_bytes() == OLD + YOUNG


@pytest.mark.parametrize("fail_at", range(0, 9))
def test_a_stop_at_any_write_is_finished_by_the_next_run(layout, host, root, small_runs,
                                                         monkeypatch, fail_at) -> None:
    """ENOSPC (or a kill) part-way through any run of lines: the next run
    finishes the torn line and the rest; young lines are never touched."""
    plan = _plan(layout, host, root)
    assert len(plan.actions[0].runs) > 8
    real_pwrite, calls = os.pwrite, []

    def failing(fd, data, offset):
        calls.append(offset)
        if len(calls) == fail_at + 1:
            real_pwrite(fd, bytes(data[:len(data) // 2 + 7]), offset)
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_pwrite(fd, data, offset)
    monkeypatch.setattr(scrub.os, "pwrite", failing)
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert "No space left" in ex.problems[0] and f"after {fail_at} of" in ex.problems[0]
    assert seg(root).read_bytes().endswith(YOUNG)
    monkeypatch.setattr(scrub.os, "pwrite", real_pwrite)
    again = _replan(layout, host)
    assert again.problems == []
    ex = execute(again, HORIZON.cutoff, layout, Limits())
    assert ex.problems == []
    assert seg(root).read_bytes() == blanked(OLD) + YOUNG


def test_a_short_write_is_continued(layout, host, root, monkeypatch) -> None:
    plan = _plan(layout, host, root)
    real_pwrite = os.pwrite
    monkeypatch.setattr(scrub.os, "pwrite",
                        lambda fd, data, off: real_pwrite(fd, bytes(data[:100]), off))
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert ex.problems == [] and seg(root).read_bytes() == blanked(OLD) + YOUNG


def test_the_descriptor_is_not_append_mode(layout, host, root, monkeypatch) -> None:
    """pwrite on an O_APPEND descriptor appends on Linux: the scrub must not use one."""
    plan = _plan(layout, host, root)
    real_open = scrub.open_regular_nofollow
    flags_seen = []

    def spy(path, flags, *a, **kw):
        flags_seen.append(flags)
        return real_open(path, flags, *a, **kw)
    monkeypatch.setattr(scrub, "open_regular_nofollow", spy)
    execute(plan, HORIZON.cutoff, layout, Limits())
    assert flags_seen == [os.O_RDWR]
    assert os.path.getsize(seg(root)) == len(OLD + YOUNG)


def _replan(layout, host):
    return plan_containers(layout, host, HORIZON, None, HoldSet(()))


def test_a_scrub_only_finishing_a_torn_line_is_described(layout, host, root) -> None:
    from boxmunge.log_bounds.plan import describe
    torn = b" " * 30 + jline(ago(40))[30:]
    plan = _plan(layout, host, root, torn + YOUNG)
    action, = plan.actions
    assert isinstance(action, Scrub) and action.lines == 0
    assert "a line a stopped run had begun to blank" in describe(action, None, done=False)


@pytest.mark.parametrize("unwritten", [0, 1, 2])
def test_a_power_cut_leaving_a_slice_unwritten_is_finished(layout, host, root, small_runs,
                                                            unwritten) -> None:
    """Pages reach the disk in any order: one 1 KiB slice of a run left as it
    was, at three places, is finished by the next run (every page pattern of
    a small run: test_jsonfile_scan)."""
    plan = _plan(layout, host, root)
    offset, length, _ = plan.actions[0].runs[1]
    data = seg(root).read_bytes()
    ex = execute(plan, HORIZON.cutoff, layout, Limits())
    assert ex.problems == []
    start = offset + unwritten * (length // 3)
    torn = bytearray(seg(root).read_bytes())
    torn[start:start + 1024] = data[start:start + 1024]           # this slice never landed
    seg(root).write_bytes(bytes(torn))
    again = _replan(layout, host)
    assert again.problems == []
    execute(again, HORIZON.cutoff, layout, Limits())
    assert seg(root).read_bytes() == blanked(OLD) + YOUNG
