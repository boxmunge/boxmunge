# SPDX-License-Identifier: Apache-2.0
"""What a project has deployed: its resolved services and the containers
actually running them.

The CVE scan and the container updater both ask, per service, which image
it should run and which image its containers really run. Reading
compose.yml literally answers both wrongly: services from `include:` are
missing, `extends:` hides an inherited `image:`, `${VAR:-default}` is not
an image name, and `<project>-<service>-1` is not the name of a container
with a custom `container_name` or of a second replica. So both read this
inventory instead: the model `docker compose config` resolves from every
compose file the project is deployed with, from the project directory as
`up` does, joined with the project's containers found by Compose labels.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from boxmunge import docker_containers
from boxmunge.compose_images import is_local_image_id, is_platform_image
from boxmunge.compose_resolve import ComposeResolveError, resolve_deployed_config
from boxmunge.docker_containers import ProjectContainer
from boxmunge.docker_run import DockerError


class InventoryError(RuntimeError):
    """The deployed model or the project's containers could not be read."""


@dataclass(frozen=True)
class DeployedService:
    """One service: what the resolved model says, and its containers."""

    name: str
    # The resolved `image:` reference, or None (build-only, or a container
    # whose service is no longer in the model).
    image: str | None
    buildable: bool
    # `up` starts it: in the model, not behind an inactive profile, and not
    # scaled to zero replicas.
    expected: bool
    containers: tuple[ProjectContainer, ...]


@dataclass(frozen=True)
class DeployedInventory:
    project: str
    # Model services first, in model order; then services that only
    # containers name (left over after a service was removed).
    services: dict[str, DeployedService]


def _services(model: dict[str, Any], what: str) -> dict[str, dict[str, Any]]:
    services = model.get("services") or {}
    if not isinstance(services, dict) or not all(
        isinstance(s, dict) for s in services.values()
    ):
        raise InventoryError(f"{what}: `services` is not a mapping of service mappings")
    for name, svc in services.items():
        image = svc.get("image")
        if image is not None and not (isinstance(image, str) and image):
            raise InventoryError(f"{what}: service {name!r} has image {image!r}")
    return services


def _scaled_to_zero(svc: dict[str, Any]) -> bool:
    """`deploy.replicas: 0` or `scale: 0`: `up` creates no container."""
    deploy = svc.get("deploy")
    replicas = deploy.get("replicas") if isinstance(deploy, dict) else None
    if replicas is None:
        replicas = svc.get("scale")
    return replicas == 0


def startup_image_ref(project: str, svc: DeployedService) -> str:
    """The image reference `compose up` starts ``svc`` from: its `image:`.

    The overlay gives every build service an `image:` (the platform's
    boxmunge.invalid/ name, see compose_images), so a build service without
    one belongs to a project still on an overlay generated before that
    rename. Compose then named the build `<project>-<service>`; this is the
    only place that old name is still looked up, and it goes away with the
    project's next overlay regeneration."""
    return svc.image or f"{project}-{svc.name}"


def pulled_services(inventory: DeployedInventory) -> dict[str, DeployedService]:
    """The services `up` starts from a registry image, the ones a pull
    refreshes. Build services are excluded, and so is a service running this
    project's own build by its platform name (boxmunge.invalid/...) or a
    bare local image ID (a source-built plugin's): no registry serves
    either, and pulling it fails."""
    return {
        name: svc for name, svc in inventory.services.items()
        if svc.expected and svc.image and not svc.buildable
        and not is_platform_image(svc.image) and not is_local_image_id(svc.image)
    }


def _models(project_dir: Path, compose_files: list[str], project_name: str,
            what: str) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Every service of the deployed model (every profile), and the names of
    those `up` starts. Raises ComposeResolveError, or InventoryError for a
    malformed model."""
    every = _services(resolve_deployed_config(
        project_dir, compose_files, project_name, all_profiles=True), what)
    # With no profiled service, `up` starts every service, and Compose
    # need not be asked again. Otherwise it must be: COMPOSE_PROFILES (in
    # the project's .env or the environment) activates profiles the
    # model does not show.
    active = every if not any(svc.get("profiles") for svc in every.values()) else (
        _services(resolve_deployed_config(project_dir, compose_files, project_name), what))
    return every, {name for name, svc in every.items()
                   if name in active and not _scaled_to_zero(svc)}


def started_images(project_dir: Path, compose_files: list[str],
                   project_name: str) -> dict[str, str]:
    """{service: startup_image_ref} for each service `up` starts, from the
    deployed model alone: Compose resolves it client-side and no container
    is listed, so the daemon is not asked. Raises ComposeResolveError when
    Compose cannot resolve the model, InventoryError when it is malformed."""
    every, started = _models(project_dir, compose_files, project_name,
                             f"compose project {project_name!r}")
    return {name: startup_image_ref(project_name, DeployedService(
                name=name, image=svc.get("image"), buildable="build" in svc,
                expected=True, containers=()))
            for name, svc in every.items() if name in started}


def load_deployed_inventory(
    project_dir: Path, compose_files: list[str], project_name: str,
) -> DeployedInventory:
    """Resolve the deployed model and join it with the project's containers.

    Raises InventoryError when Compose cannot resolve the model or Docker
    cannot list the containers.
    """
    what = f"compose project {project_name!r}"
    try:
        every, started = _models(project_dir, compose_files, project_name, what)
        containers = docker_containers.project_containers(project_name)
    except (ComposeResolveError, DockerError) as e:
        raise InventoryError(f"{what}: {e}") from e
    by_service: dict[str, list[ProjectContainer]] = defaultdict(list)
    for container in containers:
        by_service[container.service].append(container)
    services = {
        name: DeployedService(
            name=name, image=svc.get("image"), buildable="build" in svc,
            expected=name in started, containers=tuple(by_service.pop(name, ())),
        )
        for name, svc in every.items()
    }
    for name, leftover in by_service.items():
        services[name] = DeployedService(
            name=name, image=None, buildable=False, expected=False,
            containers=tuple(leftover),
        )
    return DeployedInventory(project=project_name, services=services)
