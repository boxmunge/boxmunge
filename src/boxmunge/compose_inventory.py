# SPDX-License-Identifier: Apache-2.0
"""Running Compose services, with container and image label checks.

One listing, one batched container inspect and one batched image inspect serve
an entire tick. Images must leave container creation labels to Compose.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from boxmunge import docker_containers
from boxmunge.compose_labels import IDENTITY_LABELS, has_identity, refuse_image_labels
from boxmunge.docker import (
    COMPOSE_PROJECT_LABEL, COMPOSE_SERVICE_LABEL, compose_project_filter,
)
from boxmunge.docker_run import DEFAULT_TIMEOUT, DockerError, run as _run

_LABELS = IDENTITY_LABELS
# Inspect by container ID; a container name may be reused after the listing.
FORMAT = "\t".join(["{{.ID}}", *(f'{{{{.Label "{label}"}}}}' for label in _LABELS)])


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
    rows = parse(listed.stdout)
    ids = [name for services in rows.by_project.values() for names in services.values()
           for name in names]
    docs = docker_containers._compose_docs(ids, project_name=project, timeout=timeout)
    images = docker_containers._local_images(docs, timeout=timeout)
    checked = parse("\n".join("\t".join([
        docker_containers._name(doc),
        *(doc["Config"]["Labels"].get(label, "") for label in _LABELS)]) for doc in docs))
    unreadable = dict(rows.unreadable)
    unreadable.update(checked.unreadable)
    for doc in docs:
        project_name = doc["Config"]["Labels"][COMPOSE_PROJECT_LABEL]
        try:
            if doc["Image"] not in images:
                raise docker_containers._image_gone(project_name, [doc])
            refuse_image_labels(images[doc["Image"]], doc["Image"])
        except DockerError as e:
            unreadable[project_name] = str(e)
    return RunningInventory(checked.by_project, unreadable)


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
