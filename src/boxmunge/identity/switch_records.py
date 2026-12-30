# SPDX-License-Identifier: Apache-2.0
"""The identity image switch records (image-switches.json), and the snapshots each one covers."""
from __future__ import annotations

from datetime import datetime

from boxmunge.identity.backup_state import CollectError, parse_time, rfc3339
from boxmunge.identity.backup_store import Store
from boxmunge.identity.root_dir import RootDirError

SWITCHES = "image-switches.json"


def read_switches(store: Store) -> list[dict]:
    """The image switch records, oldest first. Raises RootDirError when one isn't in the shape record_switch writes."""
    return _read(store)["switches"]


def _read(store: Store) -> dict:
    """The whole record, for a rewrite: keys a later release added stay in it."""
    record = store.read_json(SWITCHES, {"switches": []})
    rows = record["switches"]
    if not isinstance(rows, list) or not all(
            isinstance(s, dict) and all(isinstance(s.get(k), str) for k in ("from", "to", "at"))
            and all(isinstance(s.get(k, {}), dict) for k in ("reused", "kept")) for s in rows):
        raise RootDirError(f"{store.root.path / SWITCHES} holds a switch record this release did not write. Correct "
                           f"it as root, or remove the file (the pre-upgrade snapshots are then all kept, and "
                           f"none can stand in for a realm until the next switch).")
    return record


def superseded_pins(store: Store) -> dict[str, datetime]:
    """Identity image pin -> when the box last moved off it, for every pin it
    doesn't run now. Only a switch that finished moves the box off a pin, but a
    pending one may have (killed once the new image ran), so its new pin counts as
    live, as one a rollback went back to does, until the box moves off it again."""
    out: dict[str, datetime] = {}
    for switch in read_switches(store):
        state = switch.get("state", "done")
        if state == "done":
            out[switch["from"]] = parse_time(switch["at"])
        if state != "failed":
            out.pop(switch["to"], None)
    return out


def record_switch(store: Store, from_pin: str, to_pin: str, at: datetime,
                  reused: dict[str, str] | None = None, state: str = "done",
                  kept: dict[str, str] | None = None, release: str | None = None, schemas: dict | None = None) -> None:
    """P3's image switch records each switch as `pending` before it stops the old
    image and finishes it (finish_switch) once the new one runs or the old one is
    back. `reused` maps a realm to the earlier pre-upgrade snapshot file that stands
    in for it on this switch (pre_upgrade's store_not_migrated rule): kept while
    `to_pin` is. `kept` maps a realm to the snapshot from the switch this one undoes
    (switch_back): kept while `to_pin` is too, but the realm was served since, so
    unlike a reused one it never stands in for the realm on a later switch. `release`
    made the switch, and `schemas` are switch_back.read_schemas under `from_pin`."""
    record = _read(store)
    record["switches"].append({"from": from_pin, "to": to_pin, "at": rfc3339(at), "reused": dict(reused or {}),
                               "kept": dict(kept or {}), "state": state, "release": release, "schemas": schemas})
    store.write_json(SWITCHES, record)


def finish_switch(store: Store, state: str, at: datetime) -> None:
    """The latest switch is `done` (the new image runs) or `failed` (the old one runs again)."""
    record = _read(store)
    switches = record["switches"]
    if not switches or switches[-1].get("state") != "pending":
        raise CollectError("The identity image switch record has no pending switch to finish. Check "
                           "identity/backups/image-switches.json as root.")
    switches[-1].update(state=state, at=rfc3339(at))
    store.write_json(SWITCHES, record)


def pins_covered(switches: list[dict], record: dict) -> set[str]:
    """The pins a pre-upgrade snapshot is the restore point for: the one it was
    taken for, and each switch it was reused on or kept across."""
    return {record["for_pin"]} | {s["to"] for s in switches for key in ("reused", "kept")
                                  if s.get(key, {}).get(record["realm"]) == record["file"]}


def snapshot_before(store: Store, switch: dict, realm: str, realm_id: str) -> dict | None:
    """The newest pre-upgrade snapshot of `realm_id` taken for `switch` (no later one to its pin), or reused on it."""
    found = [r for r in store.snapshot_records(realm)
             if r["kind"] == "pre-upgrade" and r["realm_id"] == realm_id
             and (r["for_pin"] == switch["to"] and parse_time(r["taken_at"]) <= parse_time(switch["at"])
                  or switch.get("reused", {}).get(realm) == r["file"])]
    return found[-1] if found else None


def stand_in(store: Store, realm: str, realm_id: str) -> tuple[dict | None, dict | None]:
    """(the latest switch record, its snapshot_before of the realm)."""
    switches = read_switches(store)
    if not switches:
        return None, None
    return switches[-1], snapshot_before(store, switches[-1], realm, realm_id)
