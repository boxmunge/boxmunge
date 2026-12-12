# SPDX-License-Identifier: Apache-2.0
"""Preparation text the bridge adds to a remap-requiring upgrade's guide.

This reads deploy-readable host config only. The root migration preflight
calculates the actual byte requirement and checks the daemon under its lock.
"""
from __future__ import annotations

from dataclasses import dataclass

from boxmunge.config import ConfigError, load_config
from boxmunge.paths import BoxPaths
from boxmunge.release_version import semver_precedence
from boxmunge.userns.journal import interrupted_remedy
from boxmunge.userns.marker import SHIM, migration_in_progress
from boxmunge.userns.offset import RemapError, recorded_offset

FIRST_REMAP_REQUIRED = "0.13.0"
OUTAGE = ("Sites will be unreachable (connections refused) for about the printed downtime "
          "window per site, usually 2-3 minutes.")


@dataclass(frozen=True)
class Notice:
    kind: str  # an upgrade-notes kind: "required" (to act on) or "fact"
    message: str


def bridge_notice(paths: BoxPaths, target: str) -> Notice | None:
    # A pre-release of 0.13.0 needs the migration as much as 0.13.0 does.
    core = target.split("+", 1)[0].split("-", 1)[0]
    if semver_precedence(core) < semver_precedence(FIRST_REMAP_REQUIRED):
        return None
    try:
        # Before the offset: a migration records it at its switch, long
        # before the box runs remapped again (marker.py).
        finish = migration_in_progress(paths)
        if finish is not None and finish.startswith("userns-migrate"):
            return Notice("required", (
                "A Docker user-namespace migration is running or stopped part-way. The "
                "upgrade refuses until it is recovered. Ask the supervisor to recover it. "
                + interrupted_remedy(f"{SHIM} ") + ", then re-run the upgrade. "
                + OUTAGE))
        if finish is not None:
            return Notice("required", (
                "A Docker user-namespace rollback is running or stopped part-way, and the "
                "upgrade refuses until it is finished. Ask the supervisor to recover it. "
                + interrupted_remedy(f"{SHIM} ", rollback=True) + ", then re-run the upgrade."))
        if recorded_offset(paths) is not None:
            return Notice("fact", "already remapped; nothing to migrate (the usual upgrade "
                                  "restart only).")
        remote = load_config(paths).get("backup_remote")
    except (ConfigError, RemapError, OSError) as e:
        return Notice("required", (
            f"The migration preparation state cannot be read: {e}. Fix the host config, "
            "then run upgrade-check again."))
    backup = ("An off-site backup remote is configured; fresh pre-migration backups are "
              "synced there before downtime." if remote else
              "No off-site backup remote is configured: type exactly YES at the upgrade's "
              "terminal prompt, or ask the supervisor to run sudo "
              "/opt/boxmunge/bin/boxmunge-upgrade target " + target +
              " --accept-no-offsite-backup (headless acknowledgement).")
    return Notice("required", (
        "Docker user-namespace migration runs during this upgrade, before the release "
        "swap. The migration's check prints this box's estimated downtime as a range, "
        "on top of the usual restart (measured on a small test box: about 95-180 s). "
        "During the daemon switch every container, including Caddy, stops. " + OUTAGE + " Free space "
        "must cover image tarballs, their import and a rollback's tarballs (three times "
        "the carried image size), plus orphan volume archives, with 10% headroom; the "
        "migration preflight calculates and checks the byte requirement. " + backup))
