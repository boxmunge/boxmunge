# SPDX-License-Identifier: Apache-2.0
"""Caddy's and every container's json-file log: bound and oldest line.

Docker keeps `<id>-json.log` and rotated `<id>-json.log.N[.gz]` in the
container's directory, found through `docker inspect` (LogPath), so the data
root and the userns remap need no guessing. The oldest segment is the
highest N; a segment the scrub (log_bounds.docker_json) has blanked entirely
is skipped for the next one, while a refused or unreadable one is reported
and never stepped over. Containers whose logs the scrub cannot bound (another
driver, max-file 1) are named.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.docker_run import DockerError, run as docker_run
from boxmunge.fs_walk import open_dir_path
from boxmunge.paths import BoxPaths
from boxmunge.retention.head import HeadError, first_live_line, line_time
from boxmunge.retention.rows import OWNER_BOXMUNGE, OWNER_PROJECT, Row

DAEMON_JSON = Path("/etc/docker/daemon.json")
CADDY_CONTAINER = "boxmunge-caddy"
_SEGMENT = r"{}(?:\.(\d+)(?:\.gz)?)?"


@dataclass(frozen=True)
class ContainerLog:
    name: str
    driver: str
    log_path: str   # "" for a driver with no file
    id: str = ""
    project: str | None = None      # its compose project (docker.COMPOSE_PROJECT_LABEL)
    options: dict[str, str] = field(default_factory=dict)   # its log options (strings)


def _container(d: dict[str, Any]) -> ContainerLog:
    log = d["HostConfig"]["LogConfig"]
    labels = (d.get("Config") or {}).get("Labels") or {}
    project = labels.get(COMPOSE_PROJECT_LABEL)
    options = log.get("Config") or {}
    return ContainerLog(str(d["Name"]).lstrip("/"), log["Type"], d.get("LogPath") or "",
                        str(d.get("Id") or ""), project if isinstance(project, str) else None,
                        {str(k): str(v) for k, v in options.items()})


def list_containers() -> list[ContainerLog]:
    """Every container, stopped ones too. DockerError if docker fails."""
    ids = docker_run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"],
                     capture=True).stdout.split()
    if not ids:
        return []
    # A container removed between ps and inspect makes inspect exit 1, still
    # printing the others: only an empty answer is an error.
    done = docker_run(["docker", "container", "inspect", *ids], capture=True, check=False)
    if not done.stdout.strip() or done.stdout.strip() == "[]":
        if done.returncode != 0:
            raise DockerError(f"docker container inspect failed: {done.stderr.strip()[-300:]}")
        return []
    docs: list[dict[str, Any]] = json.loads(done.stdout)
    return [_container(d) for d in docs]


def _segments(log_path: str) -> tuple[int, list[str]]:
    """(directory descriptor, segment names oldest first), for a LogPath."""
    path = Path(log_path)
    dir_fd = open_dir_path(path.parent)
    try:
        pattern = re.compile(_SEGMENT.format(re.escape(path.name)))
        found = []
        for name in os.listdir(dir_fd):
            m = pattern.fullmatch(name)
            if m:
                found.append((-int(m.group(1) or 0), name))
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd, [name for _, name in sorted(found)]


def oldest_in(log: ContainerLog) -> tuple[datetime | None, str]:
    """(oldest line's time, "") or (None, why there is none or it cannot be read)."""
    if log.driver != "json-file":
        return None, f"driver {log.driver}: not read; its age is not bounded (only json-file logs are scrubbed)"
    if not log.log_path:
        return None, "not started: no log"
    if not log.log_path.startswith("/"):
        return None, "refused: LogPath is not an absolute path"
    try:
        dir_fd, names = _segments(log.log_path)
    except OSError as e:
        return None, f"cannot list {Path(log.log_path).parent}: {e.strerror or e}"
    try:
        for name in names:
            line = first_live_line(Path(name), dir_fd=dir_fd)
            if line is not None:
                return line_time(line, "time", name), ""
    except HeadError as e:
        return None, str(e)
    finally:
        os.close(dir_fd)
    return None, "no lines (all segments empty or blanked)"


def _size(text: str) -> str:
    m = re.fullmatch(r"(\d+)([kmg]?)", text.lower())
    return f"{m[1]} {({'': 'B', 'k': 'KB', 'm': 'MB', 'g': 'GB'})[m[2]]}" if m else text


def _size_bound(options: dict[str, Any], origin: str) -> str:
    size, count = options.get("max-size"), options.get("max-file")
    if size is None:
        return f"size: not capped ({origin} sets no max-size)"
    return f"size: {count or 1} x {_size(str(size))} ({origin})"


def caddy_bound(paths: BoxPaths) -> str:
    try:
        doc = yaml.safe_load((paths.caddy / "compose.yml").read_text())
        options = doc["services"]["caddy"]["logging"]["options"]
        return _size_bound(options, "caddy/compose.yml")
    except (OSError, yaml.YAMLError, KeyError, TypeError) as e:
        return f"unreadable: caddy/compose.yml ({type(e).__name__})"


def daemon_bound(daemon_json: Path = DAEMON_JSON) -> str:
    try:
        doc = json.loads(daemon_json.read_text())
        return _size_bound(doc.get("log-opts") or {}, "daemon.json default; a project may override")
    except FileNotFoundError:
        return f"unreadable: {daemon_json} does not exist (Docker's own default is no cap)"
    except (OSError, ValueError, AttributeError) as e:
        return f"unreadable: {daemon_json} ({type(e).__name__})"


def collect(paths: BoxPaths, max_age, containers: list[ContainerLog] | None,
            daemon_json: Path = DAEMON_JSON, error: str = "") -> list[Row]:
    """`containers` None means docker could not be asked; `error` says why."""
    cbound, dbound = caddy_bound(paths), daemon_bound(daemon_json)
    if containers is None:
        return [Row("caddy access and runtime log", OWNER_BOXMUNGE, cbound, max_age, None,
                    f"cannot ask docker: {error}"),
                Row("containers", OWNER_PROJECT, dbound, max_age, None,
                    f"cannot ask docker: {error}")]
    caddy = [c for c in containers if c.name == CADDY_CONTAINER]
    rest = [c for c in containers if c.name != CADDY_CONTAINER]
    if caddy:
        at, note = oldest_in(caddy[0])
        rows = [Row("caddy access and runtime log", OWNER_BOXMUNGE, cbound, max_age, at, note)]
    else:
        rows = [Row("caddy access and runtime log", OWNER_BOXMUNGE, cbound, max_age, None,
                    f"container {CADDY_CONTAINER} not found")]
    results = [(c, *oldest_in(c)) for c in rest]
    times = [at for _, at, _ in results if at is not None]
    unread = [(c, note) for c, at, note in results
              if at is None and not note.startswith("no lines")]
    truncated = [c for c in rest if c.driver == "json-file" and "max-size" in c.options
                 and c.options.get("max-file", "1") in ("0", "1")]
    rows.append(Row(f"containers ({len(rest)})", OWNER_PROJECT, dbound, max_age,
                    min(times) if times else None,
                    "" if times else "no container with a readable log",
                    partial=f"among the {len(times)} readable ({len(unread)} not read)" if unread else "",
                    notes=tuple(f"{c.name}: {note}" for c, note in unread) + tuple(
                        f"{c.name}: max-file 1: its age is not bounded (dockerd truncates its "
                        f"log in place, which retention-apply never blanks)" for c in truncated)))
    return rows
