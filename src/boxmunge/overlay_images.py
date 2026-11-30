# SPDX-License-Identifier: Apache-2.0
"""The image each service of production's overlay (compose.boxmunge.yml) runs.

The one reader both start checks share: the image pins'
(image_pins.pinned_image_problem) and the approved digests'
(supply_chain.start_check.digest_identity_problem). The overlay is in the
deploy-writable project dir, so root reads it through fs_nofollow.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import yaml

from boxmunge.fs_nofollow import read_text_nofollow

if TYPE_CHECKING:
    from pathlib import Path


def overlay_images(overlay: Path) -> dict[str, object]:
    """service -> its `image:` in `overlay` (None when it sets none). Raises
    OSError, UnicodeDecodeError or yaml.YAMLError for an overlay it cannot
    read."""
    doc = yaml.safe_load(read_text_nofollow(overlay))
    services = doc.get("services") if isinstance(doc, dict) else None
    return {svc: spec.get("image") for svc, spec in (services or {}).items()
            if isinstance(spec, dict)}
