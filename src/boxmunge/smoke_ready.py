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
   again every few seconds until about 60 s have passed since the wait ended
   (an attempt that starts before then may take its own smoke limit more).
   With a healthcheck on every service and none restarting, the first
   verdict is final.
3. A container Docker is bringing back counts as still starting, until its
   service has been seen restarting for 30 s. That, a container that exited
   for good, or one that reports unhealthy ends the waiting and the
   retrying. The smoke then runs once and its result decides, with a
   warning that names the service: a project whose healthcheck is never
   satisfied but whose smoke passes still deploys.
4. A smoke that could not be run is not retried, unless a container is
   starting or restarting.

Docker is asked once more, after a pause, when a look at the containers
fails (but not when it timed out), before the wait or the retries are given
up.
"""
from __future__ import annotations

import dataclasses
import subprocess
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
RESTART_LIMIT_SEC = 30   # a service seen restarting this long keeps restarting
CALM_RESET_SEC = 10      # running, not restarting, this long forgets earlier restarts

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
    restarting: list[str]    # services Docker is bringing back
    unprobed: bool           # a running container has no healthcheck

    @property
    def settling(self) -> list[str]:
        return self.starting + self.restarting


def _state(c: ProjectContainer) -> str:
    """"failed:<why>", "restarting", "starting" or "ok" for one container.
    One that is not running is restarting when its policy brings it back
    (Docker reports it as exited for a moment between restarts), and
    failed when it never will be."""
    if c.restarting:
        return "restarting"
    if not c.running:
        if c.restart_policy == "no":
            return f"failed:exited with code {c.exit_code}"
        return "restarting"
    if c.health == "unhealthy":
        return "failed:reports unhealthy"
    return "starting" if c.health == "starting" else "ok"


class _Looker:
    """Looks at the project's containers, remembering across looks (the wait
    and the retries) when each service was first seen restarting."""

    def __init__(self, project: str, containers: Containers, clock: Callable[[], float],
                 sleep: Callable[[float], None]) -> None:
        self._project, self._containers = project, containers
        self._clock, self._sleep = clock, sleep
        self._restarting_since: dict[str, float] = {}
        self._calm_since: dict[str, float] = {}

    def look(self) -> _Look:
        try:
            listed = self._containers(self._project)
        except DockerError as e:
            if isinstance(e.__cause__, subprocess.TimeoutExpired):
                raise   # Docker hangs: asking again would only double the wait
            self._sleep(POLL_SEC)   # one transient failure is not the end of the wait
            listed = self._containers(self._project)
        now = self._clock()
        by_service: dict[str, list[ProjectContainer]] = defaultdict(list)
        for c in managed(listed):
            if not c.finished_cleanly:
                by_service[c.service].append(c)
        failed: dict[str, str] = {}
        starting: list[str] = []
        restarting: list[str] = []
        unprobed = False
        for service, group in by_service.items():
            states = [_state(c) for c in group]
            reasons = [st.removeprefix("failed:") for st in states if st.startswith("failed:")]
            if reasons:
                failed[service] = reasons[0]
            elif "restarting" in states:
                self._calm_since.pop(service, None)
                since = self._restarting_since.setdefault(service, now)
                if now - since >= RESTART_LIMIT_SEC:
                    failed[service] = "keeps restarting"
                else:
                    restarting.append(service)
            else:
                calm = self._calm_since.setdefault(service, now)
                if now - calm >= CALM_RESET_SEC:
                    self._restarting_since.pop(service, None)
                if "starting" in states:
                    starting.append(service)
            unprobed = unprobed or any(c.health is None for c in group)
        return _Look(failed, starting, restarting, unprobed)


def _wait(looker: _Looker, clock, sleep, echo) -> _Look:
    """Poll until nothing is starting, something has failed, or the time is up."""
    began = clock()
    deadline = began + HEALTHCHECK_TIMEOUT_SEC
    announced = False
    while True:
        look = looker.look()
        if look.failed or not look.settling:
            break
        if not announced:
            echo(f"  Waiting for {', '.join(look.settling)} to start...")
            announced = True
        if clock() >= deadline:
            break
        sleep(POLL_SEC)
    if announced and not look.failed and not look.settling:
        echo(f"  Ready after {round(clock() - began)} s")
    return look


def _problems(look: _Look, *, after_wait: bool) -> list[str]:
    """What keeps a service from being ready. Only the wait's last look can
    find a service still settling because the time ran out, and then only
    when nothing failed (a failure ended the wait early)."""
    late = ([f"{svc} was not healthy after {HEALTHCHECK_TIMEOUT_SEC} s" for svc in look.starting]
            + [f"{svc} was still restarting after {HEALTHCHECK_TIMEOUT_SEC} s"
               for svc in look.restarting])
    return [f"{svc} {why}" for svc, why in look.failed.items()] + (
        late if after_wait and not look.failed else [])


def _noted(result: SmokeResult, problems: list[str]) -> SmokeResult:
    if not problems or result.status == "ok":
        return result
    return dataclasses.replace(result, message=f"{result.message}\n({'; '.join(problems)})")


def _gives_up(result: SmokeResult, look: _Look) -> bool:
    """A smoke that could not be run, with nothing starting or restarting
    to explain it, will not be run by waiting."""
    return result.could_not_run and not look.settling


def smoke_when_ready(
    project: str, run_once: Callable[[], SmokeResult], *,
    containers: Containers | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    echo: Callable[[str], None] = print,
    finish: Callable[[SmokeResult], SmokeResult] = lambda result: result,
) -> SmokeResult:
    """The result of `run_once()` (the project's smoke test) after the wait
    and any retries described above, passed through `finish` once: what a
    failure costs to explain (its service's logs) is spent on the result
    that is returned, not on every attempt. `project` is the Compose project
    name (staging's own for a stage); the caller prints and logs a failure,
    which is final when this returns."""
    return finish(_attempts(project, run_once, containers or read_containers, clock, sleep, echo))


def _attempts(project: str, run_once: Callable[[], SmokeResult], containers: Containers,
              clock, sleep, echo) -> SmokeResult:
    looker = _Looker(project, containers, clock, sleep)
    try:
        look = _wait(looker, clock, sleep, echo)
    except DockerError as e:
        echo(f"  WARN: cannot read the state of the containers ({e}); running the smoke test now.")
        return run_once()
    window_end = clock() + RETRY_WINDOW_SEC
    problems = _problems(look, after_wait=True)
    if problems:
        echo(f"  WARN: {'; '.join(problems)}. Running the smoke test anyway.")
    result = run_once()
    if result.status == "ok" or problems:
        return _noted(result, problems)
    try:
        look = looker.look()   # how things stand after the failure
    except DockerError as e:
        echo(f"  WARN: cannot read the state of the containers ({e}); not retrying.")
        return result
    problems = _problems(look, after_wait=False)
    if problems:
        echo(f"  WARN: {'; '.join(problems)}.")
        return _noted(result, problems)
    if not (look.unprobed or look.restarting) or _gives_up(result, look):
        return result
    announced = False
    while clock() + RETRY_SEC <= window_end:
        if not announced:
            echo(f"  Smoke test not passing yet; trying again for up to {RETRY_WINDOW_SEC} s...")
            announced = True
        sleep(RETRY_SEC)
        try:
            look = looker.look()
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
        if _gives_up(result, look):
            return result
    return result
