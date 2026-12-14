# SPDX-License-Identifier: Apache-2.0
"""Platform stops omit Compose lifecycle hooks, including on changed releases.

Container labels supply the services to reset; Compose's defined services
only narrow that list. The last overlay is private to the root process. Compose 2.35,
boxmunge's minimum, supports !reset. If preparing or running Compose fails,
stop the containers directly and raise: callers must report the incomplete
operation even when the direct stop succeeded.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from boxmunge import docker
from boxmunge.docker_run import DockerError, run as _run
from boxmunge.fs_nofollow import open_regular_nofollow

_FORMAT = '{{.ID}}\t{{.Label "' + docker.COMPOSE_SERVICE_LABEL + '"}}'
_ID = re.compile(r"[0-9a-f]{12,64}\Z")


def _containers(project: str) -> list[tuple[str, str]]:
    listed = _run(["docker", "ps", "-a", "--no-trunc",
                   *docker.compose_project_filter(project), "--format", _FORMAT], capture=True)
    containers = []
    for line in listed.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or not _ID.fullmatch(fields[0]) or not fields[1]:
            raise DockerError("Cannot read container IDs and Compose service labels; "
                              "repair the project's container labels and retry the operation")
        containers.append((fields[0], fields[1]))
    return containers


def _overlay(services: set[str]) -> str:
    # Quote labels as YAML strings, including literal dollar signs for Compose.
    if not services:
        return "services: {}\n"
    return "services:\n" + "".join(
        f"  {json.dumps(service.replace('$', '$$'))}:\n"
        "    pre_stop: !reset []\n    post_start: !reset []\n"
        for service in sorted(services))


def _direct_stop(project: str, containers: list[tuple[str, str]] | None, *,
                 down: bool, remove_volumes: bool, timeout: int) -> str:
    """Attempt every container even when another one's stop failed."""
    try:
        if containers is None:
            listed = _run(["docker", "ps", "-a", "--no-trunc",
                           *docker.compose_project_filter(project), "--format", "{{.ID}}"],
                          capture=True)
            ids = listed.stdout.split()
            if any(not _ID.fullmatch(cid) for cid in ids):
                raise DockerError("Docker returned unreadable container IDs")
        else:
            ids = [cid for cid, _ in containers]
    except Exception as e:
        return f"listing containers for the direct stop failed: {e}"
    failures = []
    for cid in ids:
        try:
            _run(["docker", "stop", "--time", str(timeout), "--", cid], capture=True)
        except Exception as e:
            failures.append(f"stopping {cid} failed: {e}")
        if down:
            try:
                _run(["docker", "rm", "--force", *(["--volumes"] if remove_volumes else []),
                      "--", cid], capture=True)
            except Exception as e:
                failures.append(f"removing {cid} failed: {e}")
    return "; ".join(failures) or "direct container stop completed"


def _stop(project_dir: Path, compose_files: list[str] | None, *, project_name: str,
          down: bool, remove_orphans: bool = False, remove_volumes: bool = False,
          project_directory: Path | None = None,
          env_file: Path | None = None, timeout: int = 15) -> None:
    docker.check_compose_project_name(project_name)
    containers = None
    try:
        containers = _containers(project_name)
        files = list(compose_files or ["compose.yml"])
        config = docker.compose_command(project_name, files,
                                        project_directory=project_directory, env_file=env_file)
        defined = set(_run([*config, "config", "--services"], cwd=project_dir,
                           capture=True).stdout.splitlines())
        services = {service for _, service in containers} & defined
        with tempfile.TemporaryDirectory(prefix="boxmunge-stop-") as scratch:
            overlay = Path(scratch) / "hooks.yml"
            fd = open_regular_nofollow(overlay, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(fd, "w") as stream:
                stream.write(_overlay(services))
            cmd = docker.compose_command(project_name, [*files, str(overlay)],
                                         project_directory=project_directory, env_file=env_file)
            if down:
                cmd.append("down")
                if remove_volumes:
                    cmd.append("-v")
                if remove_orphans:
                    cmd.append("--remove-orphans")
            else:
                cmd.extend(["stop", "-t", str(timeout)])
            _run(cmd, cwd=project_dir)
        # Compose removes orphans only when asked; otherwise stop them by ID
        # and retain their containers even for down without --remove-orphans.
        orphans = [(cid, service) for cid, service in containers if service not in defined]
        if orphans and not (down and remove_orphans):
            result = _direct_stop(project_name, orphans, down=False,
                                  remove_volumes=False, timeout=timeout)
            if result != "direct container stop completed":
                raise DockerError(result)
    except BaseException as e:
        result = _direct_stop(project_name, containers, down=down,
                              remove_volumes=remove_volumes, timeout=timeout)
        if not isinstance(e, Exception):
            e.add_note(f"Guarded Compose stop interrupted; {result}")
            raise
        raise DockerError(f"Guarded Compose {'down' if down else 'stop'} failed: {e}; "
                          f"{result}. Repair the reported cause and retry the operation; "
                          f"check `docker ps -a {' '.join(docker.compose_project_filter(project_name))}` "
                          "for remaining containers and check the project's networks and volumes") from e


def compose_down(project_dir: Path, compose_files: list[str] | None = None, *,
                 project_name: str, remove_orphans: bool = False, remove_volumes: bool = False,
                 project_directory: Path | None = None, env_file: Path | None = None) -> None:
    """Remove a project's containers with lifecycle hooks reset.

    Volumes are retained unless remove_volumes is explicitly requested.
    """
    _stop(project_dir, compose_files, project_name=project_name, down=True,
          remove_orphans=remove_orphans, remove_volumes=remove_volumes,
          project_directory=project_directory, env_file=env_file)


def compose_stop(project_dir: Path, compose_files: list[str] | None = None, *,
                 project_name: str, project_directory: Path | None = None,
                 env_file: Path | None = None, timeout: int = 15) -> None:
    """Stop a project's containers with lifecycle hooks reset; retain them."""
    _stop(project_dir, compose_files, project_name=project_name, down=False,
          project_directory=project_directory, env_file=env_file, timeout=timeout)
