# SPDX-License-Identifier: Apache-2.0
"""A production start runs each approved service at its approved digest.

Image tags are global to the Docker daemon: two projects on one tag share
whatever it names now. So the overlay (compose.boxmunge.yml) runs each
service the project's ledger approved as `<repository>@<approved digest>`
(compose_approved), and before Compose runs, every production start checks
that the overlay it starts from still does (digest_identity_problem). An
overlay rendered before an approval, or without it, would run the tag, and
with it another project's (or the registry's) newer digest: that start is
refused with the redeploy command, never run.

A release switch (a deploy, promote or rollback, or a core resuming its
install) renders the digests it runs itself, so it is not checked here. A
service pinned to an autofix image runs its pin instead; the pin check
(image_pins.pinned_image_problem) holds it. A service not yet identified
has no approved digest and runs its tag, as it did before.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import yaml

from boxmunge.image_pins import read_pins
from boxmunge.overlay_images import overlay_images
from boxmunge.redeploy_hint import redeploy_command
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import overlay_images as approved_images
from boxmunge.supply_chain.ledger import read_ledger

if TYPE_CHECKING:
    from collections.abc import Collection
    from pathlib import Path

    from boxmunge.paths import BoxPaths


def digest_identity_problem(paths: BoxPaths, project: str, overlay: Path | None,
                            starting: Collection[str], *, switching: bool) -> str | None:
    """Why a production start of the services `starting`, from `overlay`
    (None: the start runs none), would not run each approved one at its
    approved digest, or None. A `switching` start runs the digests its
    release rendered and is not checked. A pinned service is the pin
    check's. A ledger or pins record that cannot be read is the problem."""
    if switching:
        return None
    try:
        approved = approved_images(read_ledger(paths, project))
        pinned = {pin.service for pin in read_pins(paths, project)}
    except StateError as e:
        return str(e)
    wanted = {svc: ref for svc, ref in sorted(approved.items())
              if svc in starting and svc not in pinned}
    if not wanted:
        return None
    redo = redeploy_command(paths, project)
    if overlay is None:
        return (f"{', '.join(wanted)} run approved digests, but the overlay "
                f"compose.boxmunge.yml that runs them is missing, so the start would run "
                f"whatever their tags name now. Run `{redo}`, which generates it")
    try:
        runs = overlay_images(overlay)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        return f"cannot read {overlay} to check its approved digests: {e}"
    for service, ref in wanted.items():
        if runs.get(service) != ref:
            return (f"the overlay runs {runs.get(service) or 'no image'} for {service}, "
                    f"not its approved digest {ref}: it was generated before the approval "
                    f"or without it, so the start would run whatever the tag names now. "
                    f"Run `{redo}`")
    return None
