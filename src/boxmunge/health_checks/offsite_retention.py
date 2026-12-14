# SPDX-License-Identifier: Apache-2.0
"""Health check: does an off-site archive have an expiry?

With backup_remote set, the off-site archive grows without bound unless
backup_remote_max_age (backup-sync expires it, offsite_expiry) or
backup_remote_lifecycle: external (the bucket does) is set. Leaving it
unbounded is a choice, not an accident: this warns until one is set. With
backup_remote_max_age set it also warns while root's mirror of the holds
(holds.offsite_mirror) cannot be trusted, since expiry then deletes nothing.

A warning, never an error (see host_config). Reads boxmunge.yml and the
mirror, which the deploy shell can read; an unreadable or wrong config is host-config's to
report, and a retention setting that is wrong still counts as set.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, read_config
from boxmunge.fs_walk import running_as_root
from boxmunge.holds.offsite_mirror import MirrorError, read_mirror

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
        if not running_as_root():  # the journal is root-only; root's health timer reports it
            return HealthCheck(NAME, "ok", "no off-site remote is set (the migration backup "
                               "acknowledgement is checked by root)")
        from boxmunge.userns.journal import JournalError, load_journal
        try:
            journal = load_journal(paths)
        except (JournalError, OSError) as exc:
            return HealthCheck(NAME, "warn", f"cannot check the migration backup acknowledgement: {exc}")
        if journal and "offsite-ack" in journal.items:
            return HealthCheck(NAME, "warn", "The userns migration proceeded without an off-site backup. "
                               "Local backups and the rollback cannot protect against disk loss. "
                               "Set one up with sudo boxmunge-server backup-remote set; this warning stays until "
                               "backup_remote is set.")
        return HealthCheck(NAME, "ok", "no off-site remote is set")
    if config["backup_remote_max_age"] is not None:
        try:
            read_mirror(paths)
        except MirrorError as e:
            return HealthCheck(NAME, "warn", f"off-site expiry is stopped: {e}. Off-site "
                                             f"expiry needs the daily log-retention job; "
                                             f"run: sudo boxmunge-server retention-apply")
        return HealthCheck(NAME, "ok", "the off-site archive has an expiry")
    if config["backup_remote_lifecycle"] is not None:
        return HealthCheck(NAME, "ok", "the off-site archive has an expiry")
    return HealthCheck(
        NAME, "warn",
        "backup_remote is set and nothing expires the off-site archive, so it grows without "
        "bound. In boxmunge.yml set backup_remote_max_age (for example 35d) to have boxmunge "
        "expire it, or backup_remote_lifecycle: external if the bucket's own lifecycle rule "
        "does. Unset keeps the archive for ever; this warning stays until one is set")
