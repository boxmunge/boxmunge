# SPDX-License-Identifier: Apache-2.0
"""A gate that starts and then crash-loops fails the command that started it
(F21: ui enable reported success while the auth host answered 502)."""
import subprocess

import pytest

from boxmunge import gate_health, plugin_backend


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def states(monkeypatch, *sequence):
    """docker inspect answers each state in turn, then the last forever."""
    seen = list(sequence)
    calls = []

    def docker(*args):
        calls.append(args)
        status, restarts = (seen.pop(0) if len(seen) > 1 else seen[0]).split()
        restarting = str(status == "restarting").lower()
        return f"{status} {restarting} {restarts} 2026-12-10T12:00:00Z\n"

    def run(cmd, **kwargs):
        if cmd[1] == "inspect":
            return subprocess.CompletedProcess(cmd, 0, docker(*cmd[1:]), "")
        return subprocess.CompletedProcess(cmd, 0, "")

    monkeypatch.setattr(gate_health, "run_bounded", run)
    return calls


def logs(monkeypatch, text, returncode=0):
    run = gate_health.run_bounded
    monkeypatch.setattr(gate_health, "run_bounded", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, returncode, text)
                        if cmd[1] == "logs" else run(cmd, **kw))


def test_a_gate_that_stays_up_passes_after_settling(paths, monkeypatch):
    clock = Clock()
    calls = states(monkeypatch, "created 0", "running 0")
    gate_health.wait_running(paths, clock=clock, sleep=clock.sleep)
    assert calls[0] == ("inspect", "--format",
                        "{{.State.Status}} {{.State.Restarting}} {{.RestartCount}} {{.State.StartedAt}}",
                        "boxmunge-gate")
    assert gate_health.SETTLE <= clock.now <= gate_health.SETTLE + 2


def test_a_crash_looping_gate_fails_with_its_last_log_lines(paths, monkeypatch):
    clock = Clock()
    states(monkeypatch, "running 0", "restarting 1")
    logs(monkeypatch, "PermissionError: [Errno 13] Permission denied: '/config/gate.json'\n")
    with pytest.raises(ValueError) as err:
        gate_health.wait_running(paths, clock=clock, sleep=clock.sleep)
    message = str(err.value)
    assert "boxmunge-gate is restarting after 1 restart(s)" in message and "502" in message
    assert "Permission denied: '/config/gate.json'" in message
    assert str(paths.root / "gate" / "runtime") in message


def test_a_gate_that_exits_with_no_restart_policy_left_fails(paths, monkeypatch):
    clock = Clock()
    states(monkeypatch, "exited 0")
    logs(monkeypatch, "", returncode=1)
    with pytest.raises(ValueError, match=r"is exited after 0 restart\(s\)(.|\n)*\(none\)(.|\n)*docker logs exited 1"):
        gate_health.wait_running(paths, clock=clock, sleep=clock.sleep)


def test_a_gate_that_never_runs_fails_within_the_bound(paths, monkeypatch):
    clock = Clock()
    states(monkeypatch, "created 0")
    logs(monkeypatch, "")
    with pytest.raises(ValueError, match="is still created after 20 s"):
        gate_health.wait_running(paths, clock=clock, sleep=clock.sleep)
    assert clock.now <= gate_health.TIMEOUT + gate_health.POLL


def test_gate_refresh_fails_install_when_the_gate_does_not_stay_up(paths, monkeypatch):
    backend = object.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host, backend.offset, backend._gate_ready = paths, "auth.example.com", 165536, False
    calls = []
    monkeypatch.setattr(plugin_backend, "gate_runtime", lambda *args: "a" * 64)
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *args: calls.append(("systemctl", *args)))
    monkeypatch.setattr(plugin_backend, "docker", lambda *args: calls.append(("docker", *args)))

    def crash(paths_):
        assert any("--force-recreate" in call for call in calls), "checked before the gate was recreated"
        raise ValueError("The passkey gate container boxmunge-gate is restarting")
    monkeypatch.setattr(gate_health, "wait_running", crash)
    with pytest.raises(ValueError, match="restarting"):
        backend._refresh_gate({})
    assert backend._gate_ready is False
