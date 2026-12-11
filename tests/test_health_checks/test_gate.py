# SPDX-License-Identifier: Apache-2.0
"""A configured UI needs a running gate, including during probation."""
from datetime import datetime, timedelta, timezone
import subprocess

import pytest

from boxmunge import gate_health
from boxmunge.commands.health_cmd import HealthReport, _checks, run_guarded
from boxmunge.platform_services import restart as restart_services


def gate_check(paths):
    check = dict(_checks(paths))["gate"]()
    assert check.name == "gate"
    return check


def configured(paths, signal="config/ui.json"):
    path = paths.root / signal
    path.parent.mkdir(parents=True, exist_ok=True)
    if signal.endswith("runtime"):
        path.mkdir()
    else:
        path.touch()


@pytest.fixture
def docker(monkeypatch):
    calls = []

    def stub(status="running", restarts=0, age=120, restarting=False,
             inspect_error=None, inspect_code=0, inspect_stderr="", log_error=None,
             log_code=0, log_text="Permission denied: /config/gate.json\n"):
        started = (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()

        def run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if cmd[1] == "inspect":
                if inspect_error:
                    raise inspect_error
                output = f"{status} {str(restarting).lower()} {restarts} {started}\n"
                return subprocess.CompletedProcess(cmd, inspect_code, output, inspect_stderr)
            assert cmd == ["docker", "logs", "--tail", "20", "boxmunge-gate"]
            if log_error:
                raise log_error
            return subprocess.CompletedProcess(cmd, log_code, log_text)

        monkeypatch.setattr(gate_health, "run_bounded", run)
        return calls

    return stub


def test_running_stable(paths, docker):
    configured(paths)
    calls = docker()
    assert gate_check(paths).status == "ok"
    assert [cmd[1] for cmd, _ in calls] == ["inspect"]


def test_restarting_has_logs_remedy_and_probation_exit(paths, docker):
    configured(paths)
    docker(status="restarting", restarts=2, restarting=True)
    check = run_guarded("gate", dict(_checks(paths))["gate"], paths)
    assert check.status == "error"
    for text in ("restarting", "Permission denied", str(paths.root / "gate/runtime"),
                 "root", "0755", "boxmunge-gate", "sudo boxmunge-server ui setup",
                 "sudo boxmunge-server plugin heal"):
        assert text in check.detail
    report = HealthReport([check])
    assert report.exit_code == 2
    assert "ERR  gate" in report.format_text()


@pytest.mark.parametrize("status", ["exited", "dead", "created", "paused"])
def test_not_running(paths, docker, status):
    configured(paths)
    docker(status=status)
    check = gate_check(paths)
    assert check.status == "error"
    assert status in check.detail


@pytest.mark.parametrize("signal", ["config/ui.json", "gate/compose.yml", "gate/runtime"])
def test_missing_with_ui(paths, docker, signal):
    configured(paths, signal)
    docker(inspect_code=1, inspect_stderr="Error: No such object: boxmunge-gate")
    check = gate_check(paths)
    assert check.status == "error"
    assert "No such object" in check.detail
    assert "Permission denied" in check.detail


def test_no_ui_skips_docker(paths, docker):
    calls = docker(inspect_error=AssertionError("Docker must not be called"))
    assert gate_check(paths).status in {"ok", "skip"}
    assert calls == []


@pytest.mark.parametrize("error, code, stderr, detail", [
    (None, 1, "Cannot connect to the Docker daemon", "Cannot connect"),
    (FileNotFoundError("docker CLI missing"), 0, "", "docker CLI missing"),
    (subprocess.TimeoutExpired(["docker", "inspect"], 10), 0, "", "timed out"),
])
def test_docker_unreachable_is_reported(paths, docker, error, code, stderr, detail):
    configured(paths)
    docker(inspect_error=error, inspect_code=code, inspect_stderr=stderr)
    check = gate_check(paths)
    assert check.status == "error"
    assert detail in check.detail
    assert "docker inspect" in check.detail


@pytest.mark.parametrize("restarts, age, status", [(1, 30, "error"), (1, 120, "ok"),
                                                   (0, 30, "ok")])
def test_recent_restart_detection(paths, docker, restarts, age, status):
    configured(paths)
    docker(restarts=restarts, age=age)
    check = gate_check(paths)
    assert check.status == status
    if status == "error":
        assert "restart" in check.detail
        assert "Permission denied" in check.detail


def test_restarting_flag_even_with_running_status(paths, docker):
    configured(paths)
    docker(restarting=True)
    assert gate_check(paths).status == "error"


@pytest.mark.parametrize("error, code, text", [
    (None, 1, "docker logs exited 1"),
    (OSError("logs unavailable"), 0, "docker logs failed: logs unavailable"),
    (subprocess.TimeoutExpired(["docker", "logs"], 30), 0, "docker logs failed"),
])
def test_log_failure_is_reported(paths, docker, error, code, text):
    configured(paths)
    docker(status="exited", log_error=error, log_code=code)
    check = gate_check(paths)
    assert check.status == "error"
    assert text in check.detail


def test_logs_are_bounded(paths, docker):
    configured(paths)
    calls = docker(status="exited", log_text="x" * 16384)
    assert len(gate_check(paths).detail) < 18000
    _, options = calls[-1]
    assert options["keep"] <= 16384
    assert options["budget"] <= 1024 * 1024
    assert options["timeout"] <= 30


def test_upgrade_service_refresh_leaves_crash_loop_for_health(paths, docker, monkeypatch):
    from boxmunge import platform_services

    configured(paths)
    docker(status="restarting", restarts=3, restarting=True)
    monkeypatch.setattr(platform_services, "_systemctl", lambda *args:
                        subprocess.CompletedProcess(args, 0, ""))
    monkeypatch.setattr(platform_services, "docker", lambda *args: None)
    monkeypatch.setattr(gate_health, "wait_running", lambda *args:
                        pytest.fail("upgrade service refresh must not wait for the gate"))
    restart_services(paths)
    assert gate_check(paths).status == "error"
