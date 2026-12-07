# SPDX-License-Identifier: Apache-2.0
"""Health check: does an off-site archive have an expiry?

backup-sync copies and never deletes, so with backup_remote set the archive
grows without bound unless backup_remote_max_age (boxmunge expires it) or
backup_remote_lifecycle: external (the bucket does) is set. Leaving it
unbounded is a choice, not an accident: this warns until one is set.

A warning, never an error (see host_config). Reads only boxmunge.yml, which
the deploy shell can read; an unreadable or wrong config is host-config's to
report, and a retention setting that is wrong still counts as set.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, read_config

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "offsite-retention"


def check_offsite_retention(paths: BoxPaths) -> HealthCheck:
    try:
        config, _ = read_config(paths)
    except ConfigError:
        return HealthCheck(NAME, "ok", "not assessed: the host config cannot be loaded "
                                       "(host-config reports it)")
    if not config.get("backup_remote"):
        return HealthCheck(NAME, "ok", "no off-site remote is set")
    if config["backup_remote_max_age"] is not None or config["backup_remote_lifecycle"] is not None:
        return HealthCheck(NAME, "ok", "the off-site archive has an expiry")
    return HealthCheck(
        NAME, "warn",
        "backup_remote is set and nothing expires the off-site archive, so it grows without "
        "bound. In boxmunge.yml set backup_remote_max_age (for example 35d) to have boxmunge "
        "expire it, or backup_remote_lifecycle: external if the bucket's own lifecycle rule "
        "does. Unset keeps the archive for ever; this warning stays until one is set")
