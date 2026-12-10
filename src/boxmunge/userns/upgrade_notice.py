# SPDX-License-Identifier: Apache-2.0
"""Preparation text the bridge adds to a remap-requiring upgrade's guide.

This reads deploy-readable host config only. The root migration preflight
calculates the actual byte requirement and checks the daemon under its lock.
"""
from __future__ import annotations

from boxmunge.config import ConfigError, load_config
from boxmunge.paths import BoxPaths
from boxmunge.release_version import semver_precedence
from boxmunge.userns.offset import RemapError, recorded_offset

FIRST_REMAP_REQUIRED = "0.13.0"


def bridge_notice(paths: BoxPaths, target: str) -> str | None:
    if semver_precedence(target) < semver_precedence(FIRST_REMAP_REQUIRED):
        return None
    try:
        if recorded_offset(paths) is not None:
            return "already remapped; nothing to migrate (the usual upgrade restart only)."
        remote = load_config(paths).get("backup_remote")
    except (ConfigError, RemapError, OSError) as e:
        return (f"The migration preparation state cannot be read: {e}. Fix the host config, "
                "then run upgrade-check again.")
    backup = ("An off-site backup remote is configured; fresh pre-migration backups are "
              "synced there before downtime." if remote else
              "No off-site backup remote is configured: type exactly YES at the upgrade's "
              "terminal prompt, or ask the supervisor to run sudo "
              "/opt/boxmunge/bin/boxmunge-upgrade target " + target +
              " --accept-no-offsite-backup (headless acknowledgement).")
    return ("Docker user-namespace migration runs during this upgrade, before the release "
            "swap. Allow about 2-3 minutes per site on top of the usual restart. Free space "
            "must cover image tarballs, their import and a rollback's tarballs (three times "
            "the carried image size), plus orphan volume archives, with 10% headroom; the "
            "migration preflight calculates and checks the byte requirement. " + backup)
