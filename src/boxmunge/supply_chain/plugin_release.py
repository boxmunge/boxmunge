# SPDX-License-Identifier: Apache-2.0
"""A plugin's release in its supply-chain ledger.

No deploy runs for a plugin: the plugin lifecycle (plugin install, `ui
enable`, the dashboard starter's update after a platform upgrade, heal)
writes the plugin project's compose.yml itself (plugin_backend.provision).
It records here what that compose.yml runs, as a deploy records its
release (release_digests.record_release), so the nightly container-update
judges the plugin against the image just installed:

- A registry plugin is pinned by digest. Its service is approved
  `how=compose`: compose.yml names the digest and only the lifecycle moves
  it, so the gate never probes it (gate.plan_target). A container then
  running any other image is digest drift, and still warns.
- A source-built plugin runs a bare local image ID, which no registry
  serves: its ledger holds no service. Any entry an earlier release left
  (grandfathering recorded such images "not yet identified") goes.

The caller holds the plugin's project lock; the ledger lock is taken
inside it, the order every ledger writer keeps.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge.compose_images import is_local_image_id
from boxmunge.supply_chain.ledger import Ledger, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.release_digests import approved_entry

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def record_plugin_release(paths: BoxPaths, project: str, service: str, image: str,
                          now: datetime | None = None) -> None:
    """Make the plugin project's ledger hold what its compose.yml runs:
    `service` on `image` (`<repository>@<digest>`, or a local image ID).
    Docker is not asked. Raises ValueError for a registry image not pinned
    by digest, StateError for a ledger that cannot be read."""
    now = now or datetime.now(timezone.utc)
    if is_local_image_id(image):
        update_ledger(paths, project, lambda ledger: Ledger(project, {}, {}))
        return
    name = parse_image_ref(image)
    if name.digest is None:
        raise ValueError(f"plugin {project} image {image} is not pinned by digest")

    def change(ledger: Ledger) -> Ledger:
        old = ledger.services.get(service)
        # The image ID is kept for the same release; for a new one the
        # nightly records it (gate._image_known) from the running container.
        same = (old is not None and old.ref == image and old.approved is not None
                and old.approved.digest == name.digest)
        entry = approved_entry(old, image, name.repository, name.digest, "compose", now,
                               old.image_id if same else None)
        return Ledger(project, {service: entry}, {})
    update_ledger(paths, project, change)
