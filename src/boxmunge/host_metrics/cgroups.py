# SPDX-License-Identifier: Apache-2.0
"""Per-project counters from each running container's cgroup v2 directory.

ContainerMap asks Docker which running containers belong to which registered
project (one `docker ps` and one `docker inspect`, every MAP_MAX_AGE seconds
or (at most every MAP_RETRY) when a mapped cgroup disappears; never per request, never `docker stats`).
Each container's cgroup directory comes from /proc/<pid>/cgroup, so the
systemd and cgroupfs drivers and a project's cgroup_parent all work. Each
tick then reads only kernel files: cpu.stat, memory.current, memory.stat,
io.stat, cgroup.procs and the first process's net/dev.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.host_metrics import Missing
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


def parse_inspect(text: str) -> list[tuple[str, int, str, str]]:
    """(id, pid, network mode, compose project) per `docker inspect` line."""
    rows = []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) != 4 or not parts[0]:
            raise ValueError(f"unreadable docker inspect line {line[:120]!r}")
        rows.append((parts[0], int(parts[1]), parts[2], parts[3]))
    return rows


def docker_listing() -> list[tuple[str, int, str, str]]:
    """Every running compose-labelled container, in two docker calls."""
    from boxmunge.docker_run import run
    listed = run(["docker", "ps", "-q", "--no-trunc", "--filter", f"label={COMPOSE_PROJECT_LABEL}"],
                 capture=True, timeout=DOCKER_TIMEOUT)
    ids = listed.stdout.split()
    if not ids:
        return []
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


class ContainerMap:
    """Registered project -> its running containers, refreshed on age or
    when a container's cgroup disappears. A failed refresh is a Missing,
    retried after MAP_RETRY seconds."""

    def __init__(self, projects: Callable[[], set[str]], *,
                 listing: Callable[[], list[tuple[str, int, str, str]]] = docker_listing,
                 proc: Path = Path("/proc"), sys: Path = Path("/sys"),
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._projects, self._listing = projects, listing
        self._proc, self._cgroup_root = proc, sys / "fs" / "cgroup"
        self._clock = clock
        self._map: dict[str, list[Container]] | Missing = Missing("not mapped yet")
        self._due = self._refreshed_at = float("-inf")
        self.refreshes = 0

    def _refresh(self, now: float) -> None:
        from boxmunge.docker_run import DockerError
        from boxmunge.state import StateError
        self.refreshes += 1
        self._refreshed_at = now
        try:
            mapping: dict[str, list[Container]] = {name: [] for name in sorted(self._projects())}
            for cid, pid, mode, project in self._listing():
                if project not in mapping or pid <= 0:
                    continue
                try:
                    path = parse_cgroup_path(read_text(self._proc / str(pid) / "cgroup"))
                except FileNotFoundError:
                    continue  # it stopped between docker's answer and this read
                own = mode != "host" and not mode.startswith("container:")
                mapping[project].append(Container(cid, self._cgroup_root / path, own))
        except (DockerError, OSError, ValueError, StateError) as e:
            self._map, self._due = Missing(f"Cannot map containers to projects: {e}"), now + MAP_RETRY
            return
        self._map, self._due = mapping, now + MAP_MAX_AGE

    def read(self) -> dict[str, dict[str, dict[str, Any]]] | Missing:
        """{project: {container id: counters}}, or a Missing."""
        now = self._clock()
        if now >= self._due:
            self._refresh(now)
        if isinstance(self._map, Missing):
            return self._map
        result: dict[str, dict[str, dict[str, Any]]] = {}
        for project, containers in self._map.items():
            result[project] = {}
            for container in containers:
                counters = container_counters(container, self._proc)
                if counters is None:
                    # It stopped or restarted: remap soon, at most every MAP_RETRY.
                    self._due = min(self._due, self._refreshed_at + MAP_RETRY)
                else:
                    result[project][container.id] = counters
        return result
