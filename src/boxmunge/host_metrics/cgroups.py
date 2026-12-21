# SPDX-License-Identifier: Apache-2.0
"""Per-project counters from each running container's cgroup v2 directory.

ContainerMap asks Docker which running containers belong to which registered
project, and to which of its environments: compose project `<name>` is the
production part, `<name>-staging` its staging copy, unless a project is
registered under that very name (then it is that project's own production).
One `docker ps` and one `docker inspect`, on their own thread, every
MAP_MAX_AGE seconds or (at most every MAP_RETRY) when a mapped cgroup
disappears; never per request, never `docker stats`).
Each container's cgroup directory comes from /proc/<pid>/cgroup, so the
systemd and cgroupfs drivers and a project's cgroup_parent all work. Each
tick then reads only kernel files: cpu.stat, memory.current, memory.stat,
io.stat, cgroup.procs and the first process's net/dev.
"""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from boxmunge.docker import COMPOSE_PROJECT_LABEL, STAGING_SUFFIX
from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics import MAPPING, NOT_MAPPED, Missing
from boxmunge.host_metrics.procfs import parse_net_dev, read_text, source

MAP_MAX_AGE = 30.0
MAP_RETRY = 10.0
DOCKER_TIMEOUT = 10
INSPECT_FORMAT = ("{{.Id}}|{{.State.Pid}}|{{.HostConfig.NetworkMode}}|"
                  f'{{{{index .Config.Labels "{COMPOSE_PROJECT_LABEL}"}}}}')


@dataclass(frozen=True)
class Container:
    id: str
    cgroup: Path
    # False when the container uses the host's or another container's
    # network namespace: its traffic is counted there, or not at all.
    own_network: bool


def parse_cpu_stat(text: str) -> int:
    for line in text.splitlines():
        name, _, value = line.partition(" ")
        if name == "usage_usec":
            return int(value)
    raise ValueError("cpu.stat has no usage_usec")


def parse_memory(current: str, stat: str) -> int:
    """memory.current less the inactive page cache, as `docker stats` shows."""
    for line in stat.splitlines():
        name, _, value = line.partition(" ")
        if name == "inactive_file":
            return max(0, int(current) - int(value))
    raise ValueError("memory.stat has no inactive_file")


def parse_io_stat(text: str) -> tuple[int, int]:
    """(read bytes, written bytes) over every device in io.stat."""
    read = written = 0
    for line in text.splitlines():
        for field in line.split()[1:]:
            key, _, value = field.partition("=")
            if key == "rbytes":
                read += int(value)
            elif key == "wbytes":
                written += int(value)
    return read, written


def parse_cgroup_path(text: str) -> str:
    """The unified (v2) cgroup path from /proc/<pid>/cgroup, relative."""
    for line in text.splitlines():
        if line.startswith("0::"):
            path = PurePosixPath(line[3:])
            if not path.is_absolute() or ".." in path.parts:
                raise ValueError(f"unexpected cgroup path {line[3:]!r}")
            return path.as_posix().lstrip("/")
    raise ValueError("no cgroup v2 entry (is the box on cgroup v2?)")


Row = tuple[str, int, str, str]


def parse_inspect(text: str) -> tuple[list[Row], list[str]]:
    """((id, pid, network mode, compose project) per `docker inspect` line,
    the lines that are not four `|`-separated fields), so one odd line (a
    label holding `|`) costs that container, not the whole map."""
    rows, bad = [], []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) != 4 or not parts[0] or not re.fullmatch(r"-?[0-9]{1,10}", parts[1]):
            bad.append(line[:120])
            continue
        rows.append((parts[0], int(parts[1]), parts[2], parts[3]))
    return rows, bad


def docker_listing() -> tuple[list[Row], list[str]]:
    """Every running compose-labelled container, in two docker calls."""
    from boxmunge.docker_run import run
    listed = run(["docker", "ps", "-q", "--no-trunc", "--filter", f"label={COMPOSE_PROJECT_LABEL}"],
                 capture=True, timeout=DOCKER_TIMEOUT)
    ids = listed.stdout.split()
    if not ids:
        return [], []
    inspected = run(["docker", "inspect", "--format", INSPECT_FORMAT, *ids],
                    capture=True, timeout=DOCKER_TIMEOUT)
    return parse_inspect(inspected.stdout)


def _first_pid(directory: Path) -> int:
    for line in read_text(directory / "cgroup.procs").splitlines():
        return int(line)
    raise ValueError(f"{directory} has no process")


def container_counters(container: Container, proc: Path) -> dict[str, Any] | None:
    """The container's counters, each a value or a Missing; None once its
    cgroup is gone (it stopped)."""
    d = container.cgroup
    counters = {
        "cpu_usec": source(f"{d}/cpu.stat", lambda: parse_cpu_stat(read_text(d / "cpu.stat"))),
        "mem_bytes": source(f"{d}/memory.current", lambda: parse_memory(
            read_text(d / "memory.current"), read_text(d / "memory.stat"))),
        "io": source(f"{d}/io.stat", lambda: parse_io_stat(read_text(d / "io.stat"))),
        "net": source(f"the network counters of {d}", lambda: parse_net_dev(
            read_text(proc / str(_first_pid(d)) / "net" / "dev"), lambda name: name != "lo"))
        if container.own_network else None,
    }
    return counters if d.is_dir() else None


def _in_thread(work: Callable[[], None]) -> None:
    threading.Thread(target=work, name="metrics-container-map", daemon=True).start()


Units = dict[str, dict[str, list[Container]]]   # environment -> project -> containers


def _unit(compose: str, registered: set[str]) -> tuple[str, str] | None:
    """(project, environment) of a compose project, or None if not ours."""
    if compose in registered:
        return compose, PRODUCTION
    base = compose.removesuffix(STAGING_SUFFIX)
    if base != compose and base in registered:
        return base, STAGING
    return None


class ContainerMap:
    """Registered project -> its running containers, per environment. The Docker refresh runs
    off the sampling thread (*spawn*), one at a time: a slow or hung Docker
    never delays a sample, which uses the last map meanwhile. Refreshed on
    age, or (at most every MAP_RETRY) when a container's cgroup disappears.
    A failed refresh is a Missing, retried after MAP_RETRY seconds; *warn*
    (key, detail) gets the detail for the operational log."""

    def __init__(self, projects: Callable[[], set[str]], *, warn: Callable[[str, str], None],
                 listing: Callable[[], tuple[list[Row], list[str]]] = docker_listing,
                 proc: Path = Path("/proc"), sys: Path = Path("/sys"),
                 clock: Callable[[], float] = time.monotonic,
                 spawn: Callable[[Callable[[], None]], None] = _in_thread) -> None:
        self._projects, self._listing, self._warn = projects, listing, warn
        self._proc, self._cgroup_root = proc, sys / "fs" / "cgroup"
        self._clock, self._spawn = clock, spawn
        self._lock = threading.Lock()
        self._map: Units | Missing = Missing(MAPPING, "first mapping in progress")
        self._due = self._refreshed_at = float("-inf")
        self._refreshing = False
        self.refreshes = 0

    def _mapping(self) -> Units:
        registered = set(self._projects())
        mapping: Units = {PRODUCTION: {name: [] for name in sorted(registered)}, STAGING: {}}
        rows, bad = self._listing()
        if bad:
            self._warn("docker inspect", f"skipped unreadable lines: {bad[:3]!r}")
        for cid, pid, mode, compose in rows:
            unit = _unit(compose, registered)
            if unit is None or pid <= 0:
                continue
            try:
                path = parse_cgroup_path(read_text(self._proc / str(pid) / "cgroup"))
            except FileNotFoundError:
                continue  # it stopped between docker's answer and this read
            own = mode != "host" and not mode.startswith("container:")
            project, env = unit
            mapping[env].setdefault(project, []).append(Container(cid, self._cgroup_root / path, own))
        return mapping

    def _refresh(self, started: float) -> None:
        from boxmunge.docker_run import DockerError
        from boxmunge.state import StateError
        try:
            result: Units | Missing = self._mapping()
        except Exception as e:  # noqa: BLE001 - a dead refresh thread would freeze the map silently
            expected = isinstance(e, (DockerError, OSError, ValueError, StateError))
            self._warn("container map", f"Cannot map containers to projects: "
                                        f"{'' if expected else type(e).__name__ + ': '}{e}")
            result = Missing(NOT_MAPPED, str(e))
        with self._lock:
            self.refreshes += 1
            self._map, self._refreshing = result, False
            self._refreshed_at = started
            self._due = started + (MAP_RETRY if isinstance(result, Missing) else MAP_MAX_AGE)

    def read(self) -> dict[str, dict[str, dict[str, dict[str, Any]]]] | Missing:
        """{environment: {project: {container id: counters}}} from the last
        map, or a Missing. Production lists every registered project (empty
        when nothing runs); staging only the projects whose copy runs."""
        now = self._clock()
        with self._lock:
            start = now >= self._due and not self._refreshing
            self._refreshing = self._refreshing or start
            current = self._map
        if start:
            self._spawn(lambda: self._refresh(now))
            with self._lock:
                current = self._map   # a synchronous spawn (tests) has finished
        if isinstance(current, Missing):
            return current
        result: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
        for env, projects in current.items():
            result[env] = {}
            for project, containers in projects.items():
                found = result[env][project] = {}
                for container in containers:
                    counters = container_counters(container, self._proc)
                    if counters is None:
                        with self._lock:   # it stopped or restarted: remap soon
                            self._due = min(self._due, self._refreshed_at + MAP_RETRY)
                    else:
                        found[container.id] = counters
        return result
