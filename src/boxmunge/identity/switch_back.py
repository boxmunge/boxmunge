# SPDX-License-Identifier: Apache-2.0
"""Going back on the latest identity image switch, with or without fresh snapshots.

A switch-back undoes the switch that put the running image here: the latest
switch record says from the image wanted now, to the image that runs. A
release rollback is one. It must not depend on the image it leaves: that image
may be unhealthy, or answer in a contract the older release doesn't read, and
the off-box store or the system container may be what failed. The switch
changes no realm data and restores nothing, so when the fresh snapshots can't
all be taken it goes ahead, and the pre-upgrade snapshots from the switch it
undoes stand in. The owner gets one line, one log entry and one alert with the
reason, each stand-in's time, and each realm that has none (one created since).

Whether or not the fresh ones succeed, the stand-ins are kept with the image
gone back to (record_switch's `kept`): `identity restore --pre-upgrade` needs
them for a realm the newer image migrated, whose fresh snapshot the older image
can't read. Every other switch is as strict as image_switch says.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from boxmunge.identity import image_switch
from boxmunge.identity.backup import STOPS, Backups, pre_upgrade, read_switches, snapshot_before

TITLE = "Identity service goes back without a full set of fresh snapshots"


def undone_switch(switches: list[dict], running: str, to: str) -> dict | None:
    """The switch record that going from `running` to `to` undoes, or None when it isn't
    a switch-back. Later attempts that never took effect (pending or failed, and to an
    image that doesn't run) are passed over, so a switch-back that failed can be tried
    again. A record that was a switch-back itself is not undone but left behind: going to
    the newer image a second time is a forward switch."""
    earlier = list(switches)
    while earlier and earlier[-1]["to"] != running and earlier[-1].get("state", "done") != "done":
        earlier.pop()
    if not earlier or (earlier[-1]["from"], earlier[-1]["to"]) != (to, running):
        return None
    latest = earlier.pop()
    return latest if undone_switch(earlier, to, running) is None else None


@dataclass
class SwitchBack:
    backups: Backups
    to_digest: str
    stand_ins: dict[str, dict | None]       # realm -> its snapshot from the switch undone, or None

    @property
    def kept(self) -> dict[str, str]:
        return {realm: record["file"] for realm, record in self.stand_ins.items() if record is not None}

    def snapshots(self, bring_up: Callable[[], None], progress: Callable[[str], None]) -> list[dict]:
        """pre_upgrade's records once `bring_up` has the running image healthy; [] when
        either failed, for any reason, after saying so."""
        try:
            bring_up()
            return pre_upgrade(self.backups, self.to_digest, progress)
        except Exception as exc:  # noqa: BLE001 -- the way back must not depend on the image it leaves
            text = self._line(exc)
        progress(text)
        image_switch.alert(self.backups.paths, [text], TITLE)
        return []

    def _line(self, exc: Exception) -> str:
        reason = str(exc) if type(exc).__module__.startswith("boxmunge.") else f"{type(exc).__name__}: {exc}"
        reason = " ".join(reason.replace(STOPS, "").split()).rstrip(".")
        found = [f"{realm} ({r['taken_at']})" for realm, r in sorted(self.stand_ins.items()) if r is not None]
        none = [realm for realm, r in sorted(self.stand_ins.items()) if r is None]
        parts = [f"The identity service is going back to its previous image ({self.to_digest[:19]}…) without a full "
                 f"set of fresh snapshots: {reason}. The switch itself changes no realm data."]
        if found:
            parts.append(f"The snapshots from before the upgrade stand in: {', '.join(found)}.")
        if none:
            parts.append(f"No snapshot from before the upgrade stands in for {', '.join(none)} (a realm created "
                         f"since the upgrade has none).")
        return " ".join(parts)


def plan(backups: Backups, running: str, to: str, realm_ids: Callable[[], dict[str, str]]) -> SwitchBack | None:
    """The switch-back that going from `running` to `to` is, or None for any other switch.
    `realm_ids` gives realms.json's realm -> realm_id."""
    undone = undone_switch(read_switches(backups.store), running, to)
    if undone is None:
        return None
    return SwitchBack(backups, to, {realm: snapshot_before(backups.store, undone, realm, realm_id)
                                    for realm, realm_id in realm_ids().items()})
