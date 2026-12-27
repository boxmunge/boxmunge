# SPDX-License-Identifier: Apache-2.0
"""The gate is recreated whatever an attempt cut short left behind (gate_start)."""
import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from boxmunge import gate_health, gate_start

CONFLICT = 'Error response from daemon: Conflict. The container name "/boxmunge-gate" is already in use'


class Docker:
    """Containers of the gate's project as {id: (state, name)}; `ups` scripts each `compose up`."""

    def __init__(self, containers, *ups):
        self.containers, self.ups, self.calls = dict(containers), list(ups), []

    def __call__(self, argv, *, timeout, env, **_):
        verb = argv[1]
        self.calls.append((verb, timeout))
        assert env["PATH"]
        if verb == "ps":
            assert "label=com.docker.compose.project=boxmunge-gate" in argv and "--all" in argv
            return self._done("".join(f"{i} {s} {n}\n" for i, (s, n) in self.containers.items()))
        if verb == "rm":
            if getattr(self, "stuck", False):
                return self._done(err="permission denied", code=1)
            for ident in argv[3:]:
                del self.containers[ident]
            return self._done()
        assert argv[1:4] == ["compose", "-p", "boxmunge-gate"] and argv[-1] == "--force-recreate"
        return self.ups.pop(0)(self)

    @staticmethod
    def _done(out="", err="", code=0):
        return subprocess.CompletedProcess([], code, out, err)

    def state(self):
        named = [s for s, n in self.containers.values() if n == gate_health.CONTAINER]
        if not named:
            raise gate_health.GateMissing("docker inspect boxmunge-gate failed: no such object:")
        return gate_health.GateState(named[0], False, 0, datetime.now(timezone.utc))


def up(docker):
    if len(docker.containers) > 1 or any(s != "running" for s, _ in docker.containers.values()):
        return docker._done(err=CONFLICT, code=1)
    docker.containers = {"new": ("running", "boxmunge-gate")}
    return docker._done()


def cut_short(docker):
    """The replacement is made, the old gate still runs, and the time limit ends Compose."""
    docker.containers["half"] = ("created", "0bd654c1d962_boxmunge-gate")
    raise subprocess.TimeoutExpired("docker", 300)


def only_created(docker):
    docker.containers = {"new": ("created", "boxmunge-gate")}
    return docker._done()


def refused(docker):
    return docker._done(err="network is unreachable", code=1)


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(docker):
        slept = []
        monkeypatch.setattr(gate_start, "run_bounded", docker)
        monkeypatch.setattr(gate_health, "inspect_state", docker.state)
        gate_start.recreate(SimpleNamespace(root=tmp_path), sleep=slept.append)
        return slept
    return go


OLD = {"old": ("running", "boxmunge-gate")}


def test_a_running_gate_stays_up_until_compose_replaces_it(run):
    docker = Docker(OLD, up)
    assert run(docker) == []
    assert [verb for verb, _ in docker.calls] == ["ps", "compose"]
    assert docker.calls[1][1] == gate_start.UP_TIMEOUT


@pytest.mark.parametrize("left", [
    {**OLD, "half": ("created", "0bd654c1d962_boxmunge-gate")},
    {**OLD, "half": ("running", "0bd654c1d962_boxmunge-gate")},
    {"old": ("exited", "boxmunge-gate"), "half": ("created", "0bd654c1d962_boxmunge-gate")},
    {"old": ("created", "boxmunge-gate")},
])
def test_what_an_attempt_cut_short_left_goes_first(run, left):
    docker = Docker(left, up)
    assert run(docker) == []
    assert docker.containers == {"new": ("running", "boxmunge-gate")}


@pytest.mark.parametrize("first", [cut_short, only_created, refused])
def test_a_failed_attempt_is_tried_again_from_a_clean_state(run, first):
    docker = Docker(OLD, first, up)
    assert run(docker) == [gate_start.RETRY_AFTER]
    assert docker.containers == {"new": ("running", "boxmunge-gate")}


def test_two_failures_leave_nothing_half_made_and_name_both_reasons(run):
    docker = Docker(OLD, refused, cut_short)
    with pytest.raises(ValueError) as failed:
        run(docker)
    text = str(failed.value)
    assert "First: docker compose failed (exit 1): network is unreachable" in text
    assert "Second: docker compose did not finish within 300 s" in text
    assert "sudo systemctl restart boxmunge-gate.service" in text and "removed either" not in text
    assert docker.containers == OLD


def test_a_clean_up_that_fails_is_named(run):
    docker = Docker({**OLD, "half": ("created", "0bd654c1d962_boxmunge-gate")})
    docker.stuck = True
    with pytest.raises(ValueError, match="could not be removed either: docker rm failed .*permission denied"):
        run(docker)
    assert "compose" not in [verb for verb, _ in docker.calls]
