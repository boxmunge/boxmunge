# SPDX-License-Identifier: Apache-2.0
"""Finishing an image switch whose new image was still at its start-up work when the switch ended.

Its record stayed `pending`. Left like that, a later switch would take the realms for
not served since their pre-upgrade snapshots, and reuse those (pre_upgrade_offline). So
the journal tick finishes it once the new image runs and its realms are out of
`starting`, with the report and the alerts the switch itself would have given. A switch
that was killed after its new image came up is finished the same way.
"""
from __future__ import annotations

from boxmunge.identity import host_paths, image_switch, maintenance
from boxmunge.identity.backup import Backups
from boxmunge.identity.idp_starting import is_starting
from boxmunge.identity.switch_records import finish_switch, read_switches


def _pending(backups: Backups) -> dict | None:
    switches = read_switches(backups.store)
    return switches[-1] if switches and switches[-1].get("state") == "pending" else None


def finish_pending(backups: Backups, docker) -> list[str]:
    """The finished switch's lines; [] when none is pending, a switch or restore is at
    work, the new image isn't what runs, or it is still starting."""
    if _pending(backups) is None:
        return []
    with maintenance.try_held(backups.paths) as free:
        switch = _pending(backups) if free else None
        if switch is None:
            return []
        image = docker.container_image(host_paths.CONTAINERS[1])
        if image is None or image.rpartition("@")[2] != switch["to"]:
            return []
        health = backups.idp.call("health", {})
        if is_starting("health", health):
            return []
        finish_switch(backups.store, "done", backups.now())
        lines, alerts = image_switch.realm_lines(health)
        image_switch.alert(backups.paths, alerts)
        return [f"Finished the switch to identity image {switch['to'][:19]}…: its start-up work is done.", *lines]
