# SPDX-License-Identifier: Apache-2.0
"""The 0.13 migration item, with the box's durable backup/remap context."""
from dataclasses import replace

from boxmunge.config import ConfigError, read_config
from boxmunge.upgrade_notes import Entry, version_key
from boxmunge.userns.offset import RemapError, recorded_offset

ITEM_ID = "0.13.0-required-userns"


def migration_item(paths, target, installed):
    if (version_key(target.partition("-")[0]) < (0, 13, 0)
            or version_key(installed.partition("-")[0]) >= (0, 13, 0)):
        return None
    try:
        offset = recorded_offset(paths)
        config, _ = read_config(paths)
    except (RemapError, ConfigError, OSError) as exc:
        state = f"Cannot confirm remapping or backup state: {exc}. Fix the configuration and rerun the check."
    else:
        if offset:
            state = "This box is already remapped as recorded; no migration or additional downtime is needed."
        else:
            state = ("The upgrade migrates Docker before switching releases. Allow about 2-3 minutes "
                     "of downtime per site on top of the usual restart (busy hosts up to about 3 minutes). "
                     "Free space must cover image tarballs, their import, rollback tarballs and orphan "
                     "archives, plus 10%; the migration preflight reports the actual need.")
        state += (" backup_remote is set: off-site backups are configured."
                  if config.get("backup_remote") else
                  " backup_remote is unset: local backups and the 48-hour rollback have no copy "
                  "elsewhere against disk loss.")
        if not offset and not config.get("backup_remote"):
            state += (" Type the full YES at the prompt, or have the supervisor use "
                      "--accept-no-offsite-backup; generic --yes does not acknowledge this.")
        elif offset:
            state += " No migration acknowledgement is needed for an already remapped box."
    return Entry("0.13.0", ITEM_ID, "box", "before", "required",
                 "Docker user-namespace remapping is required", state,
                 "After the upgrade, check health's docker-userns row; new plugin, UI and app-key "
                 "setup waits until the 48-hour soak commits automatically if healthy.", (), None, ())


def annotate_guide(guide, paths):
    item = migration_item(paths, guide.target, guide.installed)
    if item is None or guide.below_floor:
        return guide
    entries = tuple(replace(e, change=e.change + "\n" + item.change)
                    if e.id == ITEM_ID else e for e in guide.box_before)
    if not any(e.id == ITEM_ID for e in entries):
        entries += (item,)
    return replace(guide, box_before=entries)
