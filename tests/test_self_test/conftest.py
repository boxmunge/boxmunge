# SPDX-License-Identifier: Apache-2.0
"""A box for the self-test's runs. The steps' own commands are faked; nothing
here needs Docker."""
from __future__ import annotations

import time
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from boxmunge import self_test_alerts, self_test_schedule as sched
from boxmunge.commands import backup_cmd, restore
from boxmunge.commands import self_test_cmd as st
from boxmunge.docker_run import DockerError


class Stopped(BaseException):
    """What a signal raises in a run."""


class Box:
    """The world a run sees: every part works until a test breaks one."""

    def __init__(self) -> None:
        self.docker_fails = self.down_fails = None   # words of the command that fails
        self.healthy = [True, True]                  # at the start, after the restore
        self.backup = backup_cmd.BackupResult(0)
        self.restore = 0
        self.rows = [3, 0, 3]                        # inserted, wiped, restored
        self.commands, self.downs = [], []


@pytest.fixture
def box(paths, monkeypatch):
    box = Box()

    def docker(cmd, **kwargs):
        box.commands.append((cmd, kwargs))
        if box.docker_fails and box.docker_fails in cmd:
            raise DockerError(f"{box.docker_fails} failed: registry said no")

    def down(*args, **kwargs):
        box.downs.append(args)
        if box.down_fails:
            raise DockerError(box.down_fails)
    monkeypatch.setattr(st, "docker_run", docker)
    monkeypatch.setattr(st, "compose_down", down)
    monkeypatch.setattr(st, "_step_preflight", lambda *_a: True)
    monkeypatch.setattr(st, "_wait_for_health", lambda *_a, **_k: box.healthy.pop(0))
    monkeypatch.setattr(st, "_http_post", lambda *_a, **_k: {})
    monkeypatch.setattr(st, "_http_get_json", lambda *_a, **_k: {"count": box.rows.pop(0)})
    monkeypatch.setattr(st.subprocess, "run", lambda *_a, **_k: None)
    monkeypatch.setattr(backup_cmd, "snapshot_locked", lambda *_a, **_k: box.backup)
    monkeypatch.setattr(restore, "run_restore", lambda *_a, **_k: box.restore)
    return box


@pytest.fixture
def sent(monkeypatch):
    sent = []

    def notify(_paths, title, body, **kwargs):
        sent.append((title, body, kwargs))
        return True
    monkeypatch.setattr(self_test_alerts, "notify", notify)
    return sent


@pytest.fixture
def root(paths, monkeypatch, sent):
    @contextmanager
    def lock(_paths):
        yield
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n")
    monkeypatch.setattr(sched, "running_as_root", lambda: True)
    monkeypatch.setattr(sched, "upgrade_lock", lock)
    monkeypatch.setattr(sched, "migration_in_progress", lambda _paths: None)
    monkeypatch.setattr(sched, "SCHEDULED_SHUTDOWN", paths.state / "no-shutdown")


def _unix(seconds: int) -> str:
    """A time from now, as `systemctl show --timestamp=unix` prints it."""
    return f"@{int(time.time()) + seconds}"


@pytest.fixture
def unit(monkeypatch):
    """What systemd says of the service; the run's own invocation is "one"."""
    monkeypatch.setenv("INVOCATION_ID", "one")
    unit = {"ActiveState": "failed", "InvocationID": "one", "Result": "timeout",
            "ExecMainStartTimestamp": _unix(0), "InactiveEnterTimestamp": _unix(60)}

    def show(cmd, **_kwargs):
        assert cmd[:4] == ["systemctl", "show", "boxmunge-self-test.service", "--timestamp=unix"]
        return SimpleNamespace(returncode=0, stderr="",
                               stdout="".join(f"{k}={v}\n" for k, v in unit.items()))
    monkeypatch.setattr(sched, "subprocess", SimpleNamespace(run=show))
    return unit
