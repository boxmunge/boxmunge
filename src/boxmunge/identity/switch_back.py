# SPDX-License-Identifier: Apache-2.0
"""Going back to an earlier identity image, with or without fresh snapshots.

A release rollback is the usual one. A switch is a switch-back only when all of
these hold; any other is as strict as image_switch says:

1. The latest switch that took effect put the running image here, and the release
   that made it is newer than the one running now. A newer release whose pin
   returns to an earlier image doesn't count: it may change realm data, so it
   needs its fresh snapshots.
2. The image wanted now has served on this box: a switch that took effect left it.
   It needn't be the one before the running image; a rollback can pass over several.
3. No realm's store has a lower schema than it had when the box last left that
   image. The older image would migrate a lower one (a realm created or restored
   since, under an image that reads an earlier schema), and that needs a snapshot.
   Each switch record saves every realm's schema for this. A realm that isn't in
   the record is compared with the highest schema there.

The limit of 3: when a schema can't be read (the running image is down, or its
answer is refused) or the record has none, the switch still goes ahead, and the
log and the owner's line say the check couldn't be made.

A switch-back must not depend on the image it leaves: that image may be
unhealthy, or answer in a contract the older release doesn't read, and the
off-box store or the system container may be what failed. The switch itself
changes no realm data and restores nothing, so when the fresh snapshots can't all
be taken it goes ahead, and the pre-upgrade snapshots from when the box last left
the image it returns to stand in. The owner gets one line, one log entry and one
alert with the reason, each stand-in's time, each realm that has none (one created
since), and each realm whose schema couldn't be compared.

Whether or not the fresh ones succeed, the stand-ins are kept with the image gone
back to (record_switch's `kept`): `identity restore --pre-upgrade` needs them for a
realm a newer image migrated, whose fresh snapshot the older image can't read.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from boxmunge import log
from boxmunge.identity import image_switch
from boxmunge.identity.backup import Backups
from boxmunge.identity.pre_upgrade import STOPS, pre_upgrade
from boxmunge.identity.switch_records import read_switches, snapshot_before
from boxmunge.release_version import ReleaseVersionError, precedence
from boxmunge.version import FALLBACK_VERSION

TITLE = "Identity service goes back without a full set of fresh snapshots"


def switch_away(switches: list[dict], running: str, to: str, release: str) -> dict | None:
    """The record of the latest switch that took the box off `to`, when `release` going back to
    it from `running` meets conditions 1 and 2; else None."""
    effective = _took_effect(switches, running)
    if not effective or effective[0]["to"] != running or not _older(release, effective[0].get("release")):
        return None
    return next((s for s in effective if s["from"] == to), None)


def _took_effect(switches: list[dict], running: str) -> list[dict]:
    """The switches that changed the image, latest first. An attempt left pending or failed did
    only when its image is the one that ran next, so a switch-back that failed can be tried again."""
    out, image = [], running
    for switch in reversed(switches):
        if switch["to"] == image or switch.get("state", "done") == "done":
            out.append(switch)
            image = switch["from"]
    return out


def _older(release: str, recorded: object) -> bool:
    """`release` comes before the `recorded` one. False when either isn't known (a record from
    before releases were recorded, or a package without metadata): the switch is then strict."""
    if release == FALLBACK_VERSION:
        return False
    try:
        return precedence(release) < precedence(recorded)
    except ReleaseVersionError:
        return False


def read_schemas(backups: Backups) -> dict[str, int | None] | None:
    """realm_id -> the schema of the realm's store on disk (None when the service can't read it),
    from the running image's health; None, after logging why, when it gives no answer to read."""
    try:
        health = backups.idp.call("health", {})
    except Exception as exc:  # noqa: BLE001 -- the image may be down or newer than this release reads
        log.log_warning("identity", f"The realms' store schemas couldn't be read before the image switch: "
                                    f"{_reason(exc)}.", backups.paths)
        return None
    return {row["realm_id"]: row["store_schema"] for row in health["realms"]}


def compare(schemas: dict[str, int | None], saved: object, realm_ids: dict[str, str]) -> tuple[list[str], list[str]]:
    """Condition 3: (the realms whose store is lower than `saved`, the ones that can't be compared)."""
    saved = saved if isinstance(saved, dict) else {}
    highest = max((v for v in saved.values() if isinstance(v, int)), default=None)
    names = {realm_id: realm for realm, realm_id in realm_ids.items()}
    lower, unchecked = [], []
    for realm_id in sorted(names.keys() | schemas.keys(), key=lambda i: names.get(i, i)):
        now, then = schemas.get(realm_id), saved.get(realm_id, highest)
        if not isinstance(now, int) or not isinstance(then, int):
            unchecked.append(names.get(realm_id, realm_id))
        elif now < then:
            lower.append(names.get(realm_id, realm_id))
    return lower, unchecked


@dataclass
class SwitchBack:
    backups: Backups
    to_digest: str
    stand_ins: dict[str, dict | None]       # realm -> its snapshot from when the box left to_digest, or None
    schemas: dict[str, int | None] | None   # read_schemas
    unchecked: list[str]                    # the realms condition 3 couldn't be checked for
    down: Exception | None                  # why the running image isn't healthy

    @property
    def kept(self) -> dict[str, str]:
        return {realm: record["file"] for realm, record in self.stand_ins.items() if record is not None}

    def snapshots(self, progress: Callable[[str], None]) -> list[dict]:
        """pre_upgrade's records; [] when the running image is down or they failed, for any
        reason, after saying so."""
        try:
            if self.down is not None:
                raise self.down
            records = pre_upgrade(self.backups, self.to_digest, progress)
        except Exception as exc:  # noqa: BLE001 -- the way back must not depend on the image it leaves
            text = self._line(exc)
        else:
            if self.unchecked:
                log.log_warning("identity", self._unchecked_text(), self.backups.paths)
            return records
        progress(text)
        image_switch.alert(self.backups.paths, [text], TITLE)
        return []

    def _line(self, exc: Exception) -> str:
        found = [f"{realm} ({r['taken_at']})" for realm, r in sorted(self.stand_ins.items()) if r is not None]
        none = [realm for realm, r in sorted(self.stand_ins.items()) if r is None]
        parts = [f"The identity service is going back to an earlier image ({self.to_digest[:19]}…) without a full "
                 f"set of fresh snapshots: {_reason(exc)}. The switch itself changes no realm data."]
        if found:
            parts.append(f"The snapshots from before the upgrade stand in: {', '.join(found)}.")
        if none:
            parts.append(f"No snapshot from before the upgrade stands in for {', '.join(none)} (a realm created "
                         f"since the upgrade has none).")
        if self.unchecked:
            parts.append(self._unchecked_text())
        return " ".join(parts)

    def _unchecked_text(self) -> str:
        return (f"Boxmunge couldn't check whether the older image would change the stored data of "
                f"{', '.join(self.unchecked)}.")


def _reason(exc: Exception) -> str:
    text = str(exc) if type(exc).__module__.startswith("boxmunge.") else f"{type(exc).__name__}: {exc}"
    return " ".join(text.replace(STOPS, "").split()).rstrip(".")


def plan(backups: Backups, running: str, to: str, release: str, realm_ids: Callable[[], dict[str, str]],
         bring_up: Callable[[], None]) -> SwitchBack | None:
    """The switch-back that `release` going from `running` to `to` is, or None for any other
    switch. `realm_ids` gives realms.json's realm -> realm_id; `bring_up` has the running
    image healthy, or raises."""
    away = switch_away(read_switches(backups.store), running, to, release)
    if away is None:
        return None
    down = schemas = None
    try:
        bring_up()
    except Exception as exc:  # noqa: BLE001 -- SwitchBack.snapshots says it
        down = exc
    else:
        schemas = read_schemas(backups)
    realms = realm_ids()
    lower, unchecked = compare(schemas or {}, away.get("schemas"), realms)
    if lower:
        log.log_warning("identity", f"Going back to the identity image {to[:19]}… needs fresh snapshots: it would "
                                    f"migrate the stored data of {', '.join(lower)}.", backups.paths)
        return None
    stand_ins = {realm: snapshot_before(backups.store, away, realm, realm_id) for realm, realm_id in realms.items()}
    return SwitchBack(backups, to, stand_ins, schemas, unchecked, down)
