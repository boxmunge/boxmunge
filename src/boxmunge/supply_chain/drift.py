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

A service not yet identified (`approved: null`) has nothing to drift
from, and a service outside the ledger (a build service) is not a
registry service. "Not present" is never a guess: a Docker failure raises
DockerError.

The term is "digest drift": user_drift already owns "drift" for an image
USER change.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge.docker_containers import local_image

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from boxmunge.docker_containers import ProjectContainer
    from boxmunge.image_pins import ImagePin
    from boxmunge.supply_chain.ledger import Ledger


@dataclass(frozen=True)
class DigestDrift:
    """`service` runs `running_image_id`, not `approved_digest`'s local
    image `approved_image_id` (None: the store does not have it)."""

    service: str
    running_image_id: str
    approved_digest: str
    approved_image_id: str | None


def find_digest_drift(ledger: Ledger, running: Mapping[str, ProjectContainer], *,
                      pins: Iterable[ImagePin]) -> tuple[DigestDrift, ...]:
    """The drift of each approved service in `running` ({service: its
    running container}), by service. `pins` are the project's autofix
    pins (image_pins.read_pins). Raises DockerError when the local image
    store cannot be asked, and ValueError for a container keyed under a
    service it is not."""
    pinned = {pin.service: pin.image_id for pin in pins}
    found: list[DigestDrift] = []
    for service, container in sorted(running.items()):
        if container.service != service:
            raise ValueError(f"container {container.name} runs service "
                             f"{container.service!r}, not {service!r}")
        entry = ledger.services.get(service)
        if entry is None or entry.approved is None:
            continue
        if pinned.get(service) == container.image_id:
            continue
        digest = entry.approved.digest
        image = local_image(f"{entry.repository}@{digest}")
        approved_id = None if image is None else image.image_id
        if container.image_id != approved_id:
            found.append(DigestDrift(service, container.image_id, digest, approved_id))
    return tuple(found)
