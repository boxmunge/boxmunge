# SPDX-License-Identifier: Apache-2.0
"""The minimal host config a real box always has (config/boxmunge.yml)."""
from __future__ import annotations

from boxmunge.paths import BoxPaths


def write_host_config(paths: BoxPaths) -> None:
    """Write hostname and admin_email; everything else takes its default.
    The views that derive supply-chain tiers read the host's cooldown and
    container-update settings from it."""
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.test\nadmin_email: ops@example.test\n")
