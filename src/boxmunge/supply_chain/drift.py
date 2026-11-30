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
blocks its target like a running one's: the daemon starts it again from
its own image, without Compose and so without the overlay, when its
restart policy says so (a daemon restart, a reboot). A `docker compose
run` one-off is not the service's and is left out.

A service absent from the ledger, or with `approved: null`, is not
reported here, but it is not "OK": it is "not yet identified", and the
tiers show it as such. Drift needs an approved digest to drift from.
"Not present" is never a guess: a Docker failure raises DockerError.

The term is "digest drift": user_drift already owns "drift" for an image
USER change.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge import docker_containers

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


def find_digest_drift(ledger: Ledger, containers: Iterable[ProjectContainer], *,
                      pins: Iterable[ImagePin]) -> tuple[DigestDrift, ...]:
    """One DigestDrift per drifted container of the project (`containers`,
    docker_containers.project_containers; one-offs are skipped), by
    service then container name. `pins` are the project's autofix pins
    (image_pins.read_pins). Raises DockerError when the local image store
    cannot be asked."""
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
            image = docker_containers.local_image(f"{entry.repository}@{digest}")
            approved_ids[service] = None if image is None else image.image_id
        approved_id = approved_ids[service]
        if container.image_id != approved_id:
            found.append(DigestDrift(service, container.name, container.image_id, digest,
                                     approved_id))
    return tuple(found)
