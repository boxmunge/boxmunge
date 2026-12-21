# SPDX-License-Identifier: Apache-2.0
"""A failed worker socket is reset and started again by the platform apply."""
from types import SimpleNamespace

import pytest

from boxmunge import platform_services as ps


def _run(monkeypatch, paths, *, failed, active, fail_start=()):
    calls = []

    def systemctl(*args):
        calls.append(args)
        if args[0] == "is-failed":
            return SimpleNamespace(returncode=0 if failed else 1)
        if args[0] == "is-active":
            return SimpleNamespace(returncode=0 if active else 1)
        if args[0] == "start" and args[1] in fail_start:
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(ps, "_systemctl", systemctl)
    ps._start_stopped_worker(paths)
    return calls


def test_a_failed_socket_is_reset_and_started_before_the_worker(monkeypatch, paths):
    calls = _run(monkeypatch, paths, failed=True, active=False)
    assert ("reset-failed", ps.WORKER_SOCKET, ps.WORKER_SERVICE) in calls
    assert calls.index(("start", ps.WORKER_SOCKET)) < calls.index(("start", ps.WORKER_SERVICE))


def test_a_socket_that_is_off_on_purpose_stays_off(monkeypatch, paths):
    calls = _run(monkeypatch, paths, failed=False, active=False)
    assert not [c for c in calls if c[0] in ("start", "reset-failed")]


def test_a_socket_that_will_not_start_is_reported_loudly(monkeypatch, paths, capsys):
    calls = _run(monkeypatch, paths, failed=True, active=False, fail_start=(ps.WORKER_SOCKET,))
    assert ("start", ps.WORKER_SERVICE) not in calls
    assert f"Cannot start {ps.WORKER_SOCKET}" in capsys.readouterr().err
