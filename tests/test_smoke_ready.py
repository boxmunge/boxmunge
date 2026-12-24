# SPDX-License-Identifier: Apache-2.0
"""Waiting for an app before its smoke test is judged (boxmunge.smoke_ready):
the wait, the retries, the early stop, and that nothing really sleeps."""
from __future__ import annotations

from dataclasses import replace

import pytest

from boxmunge.commands.smoke_result import SmokeResult, cannot_run
from boxmunge.docker_containers import ProjectContainer
from boxmunge.docker_run import DockerError
from boxmunge.smoke_ready import smoke_when_ready

OK = SmokeResult("ok", "")
FAIL = SmokeResult("critical", "not up yet")


def box(service: str, *, health: str | None = None, running: bool = True,
        exit_code: int | None = None, restarting: bool = False, policy: str = "no") -> ProjectContainer:
    return ProjectContainer(
        name=f"p-{service}-1", service=service, image_id="sha256:1", repo_digests=(),
        running=running, health=health, oneoff=False,
        exit_code=None if running else (0 if exit_code is None else exit_code),
        restart_policy=policy, created_from="img", restarting=restarting)


class World:
    """A fake clock that sleep advances, a container script and a smoke script."""

    def __init__(self, looks, results):
        self.now = 0.0
        self.looks = list(looks)        # containers per look; the last one repeats
        self.results = list(results)    # smoke results; the last one repeats
        self.runs = 0
        self.looked = 0
        self.lines: list[str] = []
        self.asked: list[str] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, sec: float) -> None:
        self.now += sec

    def containers(self, project: str):
        self.asked.append(project)
        self.looked += 1
        return self.looks[min(self.looked - 1, len(self.looks) - 1)]

    def run_once(self) -> SmokeResult:
        self.runs += 1
        return self.results[min(self.runs - 1, len(self.results) - 1)]

    def go(self, project: str = "proj") -> SmokeResult:
        return smoke_when_ready(project, self.run_once, containers=self.containers,
                                clock=self.clock, sleep=self.sleep, echo=self.lines.append)


def test_slow_app_without_healthcheck_passes_after_retries():
    w = World([[box("web")]], [FAIL, FAIL, FAIL, OK])
    assert w.go().status == "ok"
    assert w.runs == 4
    assert w.now == 9                      # three retries, 3 s apart
    assert not any("WARN" in line for line in w.lines)


def test_slow_app_gets_about_a_minute_then_fails_once():
    w = World([[box("web")]], [FAIL])
    result = w.go()
    assert (result.status, result.message) == ("critical", "not up yet")
    assert 57 <= w.now <= 60
    assert w.runs == 1 + w.now / 3
    assert w.lines.count("  Smoke test not passing yet; trying again for up to 60 s...") == 1


def test_healthcheck_goes_healthy_late_then_smoke_runs_once():
    starting, healthy = [box("web", health="starting")], [box("web", health="healthy")]
    w = World([starting] * 5 + [healthy], [OK])
    assert w.go().status == "ok"
    assert w.runs == 1
    assert w.lines == ["  Waiting for web to start...", "  Ready after 10 s"]


def test_all_healthy_smoke_failure_is_final_without_retry():
    w = World([[box("web", health="healthy")]], [FAIL])
    assert w.go().status == "critical"
    assert (w.runs, w.now, w.lines) == (1, 0, [])


def test_healthcheck_never_satisfied_times_out_in_90s_and_smoke_decides():
    w = World([[box("web", health="starting")]], [OK])
    assert w.go().status == "ok"
    assert w.now == 90 and w.runs == 1
    assert w.lines[-1] == "  WARN: web was not healthy after 90 s. Running the smoke test anyway."


def test_exited_container_ends_the_wait_at_once():
    w = World([[box("web", health="starting"), box("worker", running=False, exit_code=1)]], [FAIL])
    result = w.go()
    assert w.now == 0 and w.runs == 1
    assert "worker exited with code 1" in w.lines[-1]
    assert result.message == "not up yet\n(worker exited with code 1)"


def test_restarting_container_ends_the_wait_at_once():
    w = World([[box("web", restarting=True, policy="always")]], [FAIL])
    w.go()
    assert w.now == 0 and w.runs == 1
    assert "web keeps restarting" in w.lines[0]


def test_unhealthy_early_stop_and_no_retries_even_without_healthcheck_elsewhere():
    w = World([[box("web", health="unhealthy"), box("db")]], [FAIL])
    result = w.go()
    assert w.now == 0 and w.runs == 1
    assert "web reports unhealthy" in result.message


def test_permanently_unhealthy_with_passing_smoke_still_succeeds_with_warning():
    w = World([[box("web", health="starting")], [box("web", health="unhealthy")]], [OK])
    assert w.go().status == "ok"
    assert w.runs == 1
    assert w.lines[-1] == "  WARN: web reports unhealthy. Running the smoke test anyway."


def test_failure_found_while_retrying_stops_the_retries():
    crashed = [box("web", running=False, exit_code=137)]
    w = World([[box("web")], [box("web")], crashed], [FAIL])
    result = w.go()
    assert w.runs == 3
    assert "web exited with code 137" in result.message


def test_one_shot_that_finished_cleanly_is_ready_and_not_waited_for():
    w = World([[box("migrate", running=False, exit_code=0), box("web", health="healthy")]], [OK])
    assert w.go().status == "ok"
    assert (w.now, w.lines) == (0, [])


def test_one_shot_alone_means_nothing_unprobed_so_a_failure_is_final():
    w = World([[box("migrate", running=False, exit_code=0)]], [FAIL])
    w.go()
    assert w.runs == 1


def test_one_shot_that_failed_is_named():
    w = World([[box("migrate", running=False, exit_code=3)]], [OK])
    w.go()
    assert "migrate exited with code 3" in w.lines[0]


def test_smoke_that_could_not_run_is_not_retried():
    w = World([[box("web")]], [cannot_run("script missing")])
    assert w.go().could_not_run
    assert w.runs == 1 and w.now == 0


def test_could_not_run_is_retried_only_while_a_container_is_starting():
    # A restart began a healthcheck again: the second look finds it starting.
    w = World([[box("web")], [box("web", health="starting")], [box("web")]],
              [FAIL, cannot_run("no running container")])
    assert w.go().could_not_run
    assert w.runs == 3


def test_docker_error_reading_containers_runs_the_smoke_once_with_a_warning():
    def broken(project):
        raise DockerError("docker is down")
    lines: list[str] = []
    result = smoke_when_ready("proj", lambda: OK, containers=broken, clock=lambda: 0.0,
                              sleep=lambda s: None, echo=lines.append)
    assert result.status == "ok"
    assert "docker is down" in lines[0] and "WARN" in lines[0]


def test_unexpected_error_from_the_smoke_surfaces():
    w = World([[box("web")]], [OK])

    def boom():
        raise RuntimeError("bug")
    with pytest.raises(RuntimeError):
        smoke_when_ready("proj", boom, containers=w.containers, clock=w.clock, sleep=w.sleep,
                         echo=w.lines.append)


def test_asks_for_the_project_it_was_given():
    w = World([[box("web")]], [OK])
    w.go("myapp-staging")
    assert set(w.asked) == {"myapp-staging"}


def test_replica_unhealthy_names_the_service_once():
    w = World([[box("web", health="healthy"), replace(box("web"), name="p-web-2", health="unhealthy")]],
              [FAIL])
    assert w.go().message.count("web reports unhealthy") == 1
