# SPDX-License-Identifier: Apache-2.0
"""Health check: is an off-site backup set up at all?

Without backup_remote every snapshot stays on this box, so losing the box
loses them too. backup-freshness and offsite-retention only look at a remote
that is set, so this is the one place the missing remote shows.

A warning, never an error: it is the owner's choice, not a defect of a
release, and must not hold or roll back a platform upgrade. Reads
boxmunge.yml only (the deploy shell and apid's worker can read it); a config
that cannot be loaded is host-config's to report.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.backup_standing import remote_configured
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "offsite-backup"
NOT_SET = ("No off-site backup is set up: backups stay on this box only, so losing the box "
           "loses them. Set one up in the dashboard under Settings, Off-site, or see "
           "\"Off-site copies\" in OPERATIONS.md for the command line.")


def check_offsite_backup(paths: BoxPaths) -> HealthCheck:
    try:
        configured = remote_configured(paths)
    except ConfigError:
        return HealthCheck(NAME, "ok", "not assessed: the host config cannot be loaded "
                                       "(host-config reports it)")
    if not configured:
        return HealthCheck(NAME, "warn", NOT_SET)
    return HealthCheck(NAME, "ok", "backups are copied off-site")
