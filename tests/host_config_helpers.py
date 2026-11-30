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


def write_compose(project_dir, services) -> None:
    """A compose.yml running each of `services` from a registry image, as a
    deployed project always has (the supply-chain views list its services)."""
    import yaml
    path = project_dir / "compose.yml"
    if path.exists():
        return
    path.write_text(yaml.safe_dump({"services": {
        svc: {"image": f"registry.example.test/{svc}:1"} for svc in services}}))
