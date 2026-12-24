# SPDX-License-Identifier: Apache-2.0
"""Run a project's smoke test once its app has had time to come up.

`docker compose up -d` returns as soon as the containers are started, so a
smoke test run at once judges an app that is still booting. Every start
that is followed by a smoke test (deploy, promote, rollback, stage, resume,
recover, quarantine lift, userns bring-up) runs it through
`smoke_when_ready`; the periodic check, `check` and the MCP check run the
smoke exactly once, as before.

1. Wait for the containers that declare a healthcheck, 90 s at most. A
   container without one is not waited for; a one-shot that ran to
   completion is ready.
2. Run the smoke. If it fails and a service has no healthcheck, run it
   again every few seconds until 60 s have passed since the wait ended. With
   a healthcheck on every service, the first verdict is final.
3. A container that has exited, is restarting or reports unhealthy ends the
   waiting and the retrying at once. The smoke then runs once and its result
   decides, with a warning that names the service: a project whose
   healthcheck is never satisfied but whose smoke passes still deploys.
4. A smoke that could not be run is not retried, unless a container is
   still starting.
"""
from __future__ import annotations

import dataclasses
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from boxmunge import docker_containers
from boxmunge.commands.smoke_result import SmokeResult
from boxmunge.container_recreate import HEALTHCHECK_TIMEOUT_SEC, managed
from boxmunge.docker_containers import ProjectContainer
from boxmunge.docker_run import DockerError

POLL_SEC = 2
RETRY_SEC = 3
RETRY_WINDOW_SEC = 60

Containers = Callable[[str], list[ProjectContainer]]


def read_containers(project: str) -> list[ProjectContainer]:
    """The project's containers from Docker (the default of `containers`;
    tests replace this so that none is asked)."""
    return docker_containers.project_containers(project)


@dataclass(frozen=True)
class _Look:
    """One look at a project's containers."""

    failed: dict[str, str]   # service -> why it will not come up
    starting: list[str]      # services whose healthcheck has not passed yet
    unprobed: bool           # a running container has no healthcheck


def _failure(c: ProjectContainer) -> str | None:
    if c.restarting:
        return "keeps restarting"
    if not c.running:
        return f"exited with code {c.exit_code}"
    if c.health == "unhealthy":
        return "reports unhealthy"
    return None


def _look(project: str, containers: Containers) -> _Look:
    by_service: dict[str, list[ProjectContainer]] = defaultdict(list)
    for c in managed(containers(project)):
        if not c.finished_cleanly:
            by_service[c.service].append(c)
    failed: dict[str, str] = {}
    starting: list[str] = []
    unprobed = False
    for service, group in by_service.items():
        reasons = [r for c in group if (r := _failure(c))]
        if reasons:
            failed[service] = reasons[0]
        elif any(c.health == "starting" for c in group):
            starting.append(service)
        unprobed = unprobed or any(c.health is None for c in group)
    return _Look(failed, starting, unprobed)


def _wait(project: str, containers: Containers, clock, sleep, echo) -> _Look:
    """Poll until nothing is starting, something has failed, or the time is up."""
    began = clock()
    deadline = began + HEALTHCHECK_TIMEOUT_SEC
    announced = False
    while True:
        look = _look(project, containers)
        if look.failed or not look.starting:
            break
        if not announced:
            echo(f"  Waiting for {', '.join(look.starting)} to start...")
            announced = True
        if clock() >= deadline:
            break
        sleep(POLL_SEC)
    if announced and not look.failed and not look.starting:
        echo(f"  Ready after {round(clock() - began)} s")
    return look


def _problems(look: _Look, *, after_wait: bool) -> list[str]:
    """What keeps a service from being ready. Only the wait's last look can
    find a service still starting because the time ran out, and then only
    when nothing failed (a failure ended the wait early)."""
    late = [f"{svc} was not healthy after {HEALTHCHECK_TIMEOUT_SEC} s" for svc in look.starting]
    return [f"{svc} {why}" for svc, why in look.failed.items()] + (
        late if after_wait and not look.failed else [])


def _noted(result: SmokeResult, problems: list[str]) -> SmokeResult:
    if not problems or result.status == "ok":
        return result
    return dataclasses.replace(result, message=f"{result.message}\n({'; '.join(problems)})")


def smoke_when_ready(
    project: str, run_once: Callable[[], SmokeResult], *,
    containers: Containers | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    echo: Callable[[str], None] = print,
) -> SmokeResult:
    """The result of `run_once()` (the project's smoke test) after the wait
    and any retries described above. `project` is the Compose project name
    (staging's own for a stage); the caller prints and logs a failure, which
    is final when this returns."""
    containers = containers or read_containers
    try:
        look = _wait(project, containers, clock, sleep, echo)
    except DockerError as e:
        echo(f"  WARN: cannot read the state of the containers ({e}); running the smoke test now.")
        return run_once()
    problems = _problems(look, after_wait=True)
    if problems:
        echo(f"  WARN: {'; '.join(problems)}. Running the smoke test anyway.")
    result = run_once()
    if result.status == "ok" or problems or not look.unprobed:
        return _noted(result, problems)
    if result.could_not_run and not look.starting:
        return result
    window_end = clock() + RETRY_WINDOW_SEC
    announced = False
    while clock() + RETRY_SEC <= window_end:
        if not announced:
            echo(f"  Smoke test not passing yet; trying again for up to {RETRY_WINDOW_SEC} s...")
            announced = True
        sleep(RETRY_SEC)
        try:
            look = _look(project, containers)
        except DockerError as e:
            echo(f"  WARN: cannot read the state of the containers ({e}); not retrying.")
            return result
        problems = _problems(look, after_wait=False)
        result = run_once()
        if result.status == "ok":
            return result
        if problems:
            echo(f"  WARN: {'; '.join(problems)}.")
            return _noted(result, problems)
        if result.could_not_run and not look.starting:
            return result
    return result
