# SPDX-License-Identifier: Apache-2.0
"""Deadlines: one reaper thread fires armed actions; failures are loud, not silent."""
import threading

import pytest

from gate.app import Deadlines

WAIT = 1.0


def test_armed_action_fires_after_delay():
    fired = threading.Event()
    Deadlines().arm(0.05, fired.set)
    assert fired.wait(WAIT)


def test_cancel_before_deadline_never_fires():
    deadlines = Deadlines()
    fired = threading.Event()
    deadlines.cancel(deadlines.arm(0.1, fired.set))
    later = threading.Event()
    deadlines.arm(0.2, later.set)
    assert later.wait(WAIT)
    assert not fired.is_set()


def test_raising_action_does_not_stop_later_deadlines():
    deadlines = Deadlines()
    fired = threading.Event()

    def boom():
        raise ValueError("broken deadline")

    deadlines.arm(0.02, boom)
    deadlines.arm(0.1, fired.set)
    assert fired.wait(WAIT)


def test_thread_start_failure_raises_and_leaves_no_entry(monkeypatch):
    deadlines = Deadlines()
    real_start = threading.Thread.start
    calls = []

    def failing_start(self):
        calls.append(self)
        if len(calls) == 1:
            raise RuntimeError("can't start new thread")
        real_start(self)

    monkeypatch.setattr(threading.Thread, "start", failing_start)
    with pytest.raises(RuntimeError):
        deadlines.arm(0.05, lambda: None)
    assert deadlines._due == {}
    fired = threading.Event()
    deadlines.arm(0.05, fired.set)
    assert fired.wait(WAIT)
