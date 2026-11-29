# SPDX-License-Identifier: Apache-2.0
"""read_caddy_runtime_log: stderr only, bounded, every failure a DockerError."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge import caddy_runtime_log
from boxmunge.bounded_run import OutputBudgetExceeded, OutputNotClosed
from boxmunge.caddy_runtime_log import RUNTIME_LOG_BYTES, read_caddy_runtime_log
from boxmunge.docker import DockerError


def _fake(monkeypatch, *, returncode: int = 0, stderr: str = "", raises=None) -> list:
    calls = []

    def run_bounded(cmd, **kwargs):
        calls.append((cmd, kwargs))
        if raises is not None:
            raise raises
        return subprocess.CompletedProcess(cmd, returncode, None, stderr)
    monkeypatch.setattr(caddy_runtime_log, "run_bounded", run_bounded)
    return calls


def test_reads_only_stderr_bounded_by_window_and_bytes(monkeypatch) -> None:
    calls = _fake(monkeypatch, stderr='{"logger":"tls.obtain"}\n')
    assert read_caddy_runtime_log(90) == '{"logger":"tls.obtain"}\n'
    [(cmd, kwargs)] = calls
    # No --tail: it counts the access log on stdout too, and would shorten
    # the window unseen.
    assert cmd == ["docker", "logs", "--since=90m", "boxmunge-caddy"]
    assert kwargs["stdout"] is subprocess.DEVNULL and kwargs["stderr"] is subprocess.PIPE
    assert kwargs["keep"] == kwargs["budget"] == RUNTIME_LOG_BYTES
    assert kwargs["env"]["PATH"].startswith("/usr/local/sbin")


@pytest.mark.parametrize("raises, says", [
    (FileNotFoundError("docker"), "docker is not available here"),
    (subprocess.TimeoutExpired(["docker"], 120), "did not finish within 120 s"),
    (OutputBudgetExceeded(["docker"], "stderr", RUNTIME_LOG_BYTES),
     "more than 16 MiB of runtime log in the last 30 minutes; ask for a shorter window"),
    (OutputNotClosed(["docker"], "stderr"), "left stderr open"),
], ids=["no-docker", "timeout", "too-much", "held-open"])
def test_every_failure_is_a_docker_error_saying_why(monkeypatch, raises, says) -> None:
    _fake(monkeypatch, raises=raises)
    with pytest.raises(DockerError, match=says):
        read_caddy_runtime_log(30)


def test_a_failed_docker_logs_shows_dockers_error(monkeypatch) -> None:
    _fake(monkeypatch, returncode=1,
          stderr="Error response from daemon: No such container: boxmunge-caddy\n")
    with pytest.raises(DockerError, match="exit 1.*No such container"):
        read_caddy_runtime_log(30)


@pytest.mark.parametrize("last", [
    '{"logger":"tls.obtain","identifier":"other-project.example.com"}',
    "Error: other-project.example.com: no solvers",
    "panic: other-project.example.com",
], ids=["json", "error-prefixed", "panic"])
def test_a_failure_never_echoes_caddys_own_lines(monkeypatch, last) -> None:
    _fake(monkeypatch, returncode=1, stderr=f"{last}\n")
    with pytest.raises(DockerError) as excinfo:
        read_caddy_runtime_log(30)
    assert "other-project" not in str(excinfo.value)
    assert "exit 1" in str(excinfo.value) and "not docker's own message" in str(excinfo.value)


def test_the_fixture_host_reports_a_missing_log_as_a_docker_error(tmp_path) -> None:
    from boxmunge.api.dev.fixture_host import FixtureHost
    from boxmunge.paths import BoxPaths
    with pytest.raises(DockerError, match="no Caddy log"):
        FixtureHost(BoxPaths(tmp_path)).caddy_runtime_log(60)
