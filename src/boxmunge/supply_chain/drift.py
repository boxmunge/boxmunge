# SPDX-License-Identifier: Apache-2.0
"""Digest drift: a service running an image the box did not approve.

The ledger approves one registry digest per service. A running container
whose image is not the local image `<repository>@<approved digest>` names
has drifted: something ran another image (a `docker pull` and recreate by
hand, a tag that moved under a start that bypassed the overlay). A
service pinned to an autofix image (image_pins) runs its pin, so a
container on the pin's image is not drift; one on neither image is. An
approved image the local store no longer has is drift too: the box cannot
show the container runs it (`approved_image_id=None`).

Every container counts, each judged by its own service: every replica,
and a stopped container too. A stopped container's drift is alerted and
blocks its target like a running one's: a start that bypasses Compose (a
daemon restart under `restart: always`, or `docker start`) runs its own
image. A `docker compose run` one-off is not the service's and is left
out.

The views judge the whole box from one read (docker_containers.
fleet_containers) with `local=fleet_lookup(...)`: the approved image is
the one a container's image ID or repo digests say is
`<repository>@<digest>`. An approved image no container runs is then
reported as `approved_image_id=None`; whether a container drifted is the
same either way.

A service absent from the ledger, or with `approved: null`, is not
reported here, but it is not "OK": it is "not yet identified", and the
tiers show it as such. Drift needs an approved digest to drift from.
"Not present" is never a guess: a Docker failure raises DockerError.

The term is "digest drift": user_drift already owns "drift" for an image
USER change.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge import docker_containers
from boxmunge.compose_images import is_platform_image
from boxmunge.docker_run import DockerError
from boxmunge.supply_chain.refs import parse_image_ref

if TYPE_CHECKING:
    from collections.abc import Iterable

    from boxmunge.docker_containers import ProjectContainer
    from boxmunge.image_pins import ImagePin
    from boxmunge.supply_chain.ledger import Ledger


@dataclass(frozen=True)
class DigestDrift:
    """Container `container` of `service` runs `running_image_id`, not
    `approved_digest`'s local image `approved_image_id` (None: the store
    does not have it)."""

    service: str
    container: str
    running_image_id: str
    approved_digest: str
    approved_image_id: str | None


def _store_image_id(ref: str) -> str | None:
    image = docker_containers.local_image(ref)
    return None if image is None else image.image_id


def fleet_lookup(containers: Iterable[ProjectContainer]) -> Callable[[str], str | None]:
    """A `local` for find_digest_drift answered from containers already
    read: the image ID of the container image that is `<repository>@<digest>`
    (its ID is the digest, or a repo digest of its names it), else None.
    Raises DockerError when two images claim one reference."""
    by_ref: dict[tuple[str, str], str] = {}
    by_id: set[str] = set()
    for c in containers:
        by_id.add(c.image_id)
        for entry in c.repo_digests:
            if is_platform_image(entry):
                continue
            try:
                name = parse_image_ref(entry)
            except ValueError as e:
                raise DockerError(f"image {c.image_id} has repo digest {entry!r}: {e}") from e
            if name.digest is None:
                continue
            key = (name.repository, name.digest)
            if by_ref.setdefault(key, c.image_id) != c.image_id:
                raise DockerError(f"{entry} names two local images, {by_ref[key]} and "
                                  f"{c.image_id}")

    def local(ref: str) -> str | None:
        name = parse_image_ref(ref)
        if name.digest in by_id:
            return name.digest
        return by_ref.get((name.repository, name.digest or ""))
    return local


def find_digest_drift(ledger: Ledger, containers: Iterable[ProjectContainer], *,
                      pins: Iterable[ImagePin],
                      local: Callable[[str], str | None] = _store_image_id,
                      ) -> tuple[DigestDrift, ...]:
    """One DigestDrift per drifted container of the project (`containers`,
    docker_containers.project_containers; one-offs are skipped), by
    service then container name. `pins` are the project's autofix pins
    (image_pins.read_pins). `local` names the local image ID of a
    `<repository>@<digest>` (None: not here); by default the local image
    store is asked. Raises DockerError when it cannot be asked."""
    pinned = {pin.service: pin.image_id for pin in pins}
    approved_ids: dict[str, str | None] = {}
    found: list[DigestDrift] = []
    for container in sorted(containers, key=lambda c: (c.service, c.name)):
        service = container.service
        entry = ledger.services.get(service)
        if container.oneoff or entry is None or entry.approved is None:
            continue
        if pinned.get(service) == container.image_id:
            continue
        digest = entry.approved.digest
        if service not in approved_ids:
            approved_ids[service] = local(f"{entry.repository}@{digest}")
        approved_id = approved_ids[service]
        if container.image_id != approved_id:
            found.append(DigestDrift(service, container.name, container.image_id, digest,
                                     approved_id))
    return tuple(found)
