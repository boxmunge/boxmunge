# SPDX-License-Identifier: Apache-2.0
"""Running Compose services, identified by Compose's creation labels.

One listing serves an entire tick. Image labels are checked at deploy,
start and supply-chain pull; probes clear their own membership labels.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from boxmunge.compose_labels import IDENTITY_LABELS, has_identity
from boxmunge.docker import (
    COMPOSE_PROJECT_LABEL, COMPOSE_SERVICE_LABEL, compose_project_filter,
)
from boxmunge.docker_run import DEFAULT_TIMEOUT, DockerError, run as _run

_LABELS = IDENTITY_LABELS
FORMAT = "\t".join(["{{.Names}}", *(f'{{{{.Label "{label}"}}}}' for label in _LABELS)])


@dataclass(frozen=True)
class RunningInventory:
    """{compose project: {service: names of its running containers}},
    `docker compose run` one-offs excluded, names sorted."""

    by_project: Mapping[str, Mapping[str, tuple[str, ...]]]
    # {compose project: why its containers cannot be told apart}: one
    # project's mislabelled container must not blind the checks of the rest.
    unreadable: Mapping[str, str]

    def services(self, project: str) -> dict[str, list[str]]:
        """{service: names of its running containers} for one project.
        Raises DockerError when one of its containers has no service label."""
        if project in self.unreadable:
            raise DockerError(self.unreadable[project])
        return {svc: list(names) for svc, names in self.by_project.get(project, {}).items()}

    def is_running(self, project: str, service: str | None = None) -> bool:
        """Whether the project (or that service of it) has a running container."""
        running = self.services(project)
        return bool(running) if service is None else service in running


def running_inventory(project: str | None = None, *,
                      timeout: int = DEFAULT_TIMEOUT) -> RunningInventory:
    """The running containers Compose labels: the whole box's, or one
    project's. Raises DockerError when Docker cannot be asked (or does not
    answer within *timeout* seconds), so an empty answer always means "none
    running"."""
    scope = (compose_project_filter(project) if project is not None
             else ["--filter", f"label={COMPOSE_PROJECT_LABEL}"])
    listed = _run(["docker", "ps", *scope, "--format", FORMAT], capture=True, timeout=timeout)
    return parse(listed.stdout)


def parse(stdout: str) -> RunningInventory:
    """The inventory from `docker ps --format FORMAT` output."""
    found: dict[str, dict[str, list[str]]] = {}
    unreadable: dict[str, str] = {}
    for line in stdout.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 1 + len(_LABELS):
            raise DockerError(f"docker ps returned a line that is not {1 + len(_LABELS)} "
                              f"tab-separated fields: {line!r}")
        name, project, service, oneoff, *_ = fields
        if not has_identity(dict(zip(_LABELS, fields[1:], strict=True))):
            continue
        if not service:
            unreadable[project] = (
                f"container {name} carries the compose project label but no "
                f"{COMPOSE_SERVICE_LABEL} label, so its service is unknown. Remove it "
                f"(`docker rm -f {name}`) or relabel it.")
            continue
        if oneoff.lower() == "true":
            continue
        found.setdefault(project, {}).setdefault(service, []).append(name)
    return RunningInventory({
        project: {svc: tuple(sorted(names)) for svc, names in sorted(services.items())}
        for project, services in found.items()}, unreadable)
