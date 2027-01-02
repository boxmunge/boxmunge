# SPDX-License-Identifier: Apache-2.0
"""What ends a self-test from outside: an upgrade or rollback the owner
started, which goes before the weekly run, and the time an attempt may take.

The upgrade shim (scripts/boxmunge-upgrade.d/selftest.sh) stops the service
and leaves the id of the start it stopped in upgrade-root/self-test-stopped.
"""
from __future__ import annotations

import signal
from collections.abc import Iterator
from contextlib import contextmanager

from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths


def stopped_for_upgrade(paths: BoxPaths, invocation: str | None) -> bool:
    """Whether the shim stopped that start of the service. A note that cannot
    be read is logged, and the run then counts as an interrupted one."""
    if not invocation:
        return False
    try:
        return (read_text_nofollow_or_none(paths.self_test_stopped) or "").strip() == invocation
    except (OSError, UnicodeDecodeError) as e:
        log_error("self-test", f"cannot tell whether an upgrade stopped the self-test: "
                               f"{paths.self_test_stopped}: {e}", paths)
        return False


class TimeLimit(BaseException):
    """BaseException, as each step reports an Exception as its own failure."""


def _on_alarm(_signum: int, _frame: object) -> None:
    raise TimeLimit


@contextmanager
def time_limit(seconds: float | None) -> Iterator[None]:
    """Raise TimeLimit in the body after `seconds`; None sets no limit."""
    if seconds is None:
        yield
        return
    previous = signal.signal(signal.SIGALRM, _on_alarm)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous)
