"""The exec into a service never reads the operator's terminal."""
from __future__ import annotations

import subprocess
from pathlib import Path

from boxmunge import service_exec


def _record(monkeypatch) -> list[dict]:
    calls: list[dict] = []

    def fake(cmd, **kwargs):
        calls.append(kwargs)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(service_exec, "run_bounded", fake)
    return calls


def test_a_command_in_a_service_gets_no_stdin_by_default(monkeypatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch)
    service_exec.run_in_service(tmp_path, "p", "db", "true", timeout=5)
    assert calls[0]["stdin"] is subprocess.DEVNULL


def test_a_command_in_a_service_keeps_stdin_it_is_given(monkeypatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch)
    sentinel = object()
    service_exec.run_in_service(tmp_path, "p", "db", "true", timeout=5, stdin=sentinel)
    assert calls[0]["stdin"] is sentinel


def test_the_stop_gets_no_stdin(monkeypatch, tmp_path: Path) -> None:
    calls = _record(monkeypatch)
    service_exec._stop(["docker", "x"], "n.pid", tmp_path)
    assert calls[0]["stdin"] is subprocess.DEVNULL
