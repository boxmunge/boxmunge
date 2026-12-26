# SPDX-License-Identifier: Apache-2.0
"""The snapshots an identity image switch takes first, or what stands in for them."""
from __future__ import annotations

import os
from collections.abc import Callable

from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup import Backups
from boxmunge.identity.backup_state import BROKEN_COPY, LOCK_WAIT, STATE, CollectError, empty_state, read_all
from boxmunge.identity.export_snapshot import ExportRefused
from boxmunge.identity.idp_starting import ADMIN_STARTING
from boxmunge.identity.journal_copies import parse
from boxmunge.identity.offbox import OffboxError
from boxmunge.identity.switch_records import stand_in

# Not-ready states that stop an image switch (store_not_migrated reuses its last snapshot).
BLOCKERS = ("store_too_new", "journal_too_new", "start_up_failed")
STOPS = "The identity image switch stops here; nothing was switched."


def _reusable(backups: Backups, row: dict, head_ok: bool | None) -> dict:
    """The pre-upgrade snapshot that stands in for a `store_not_migrated` realm.

    Its start-up migration failed and every op on it is refused, so its store is
    unchanged since the snapshot taken before the switch that failed: the latest
    switch record's. Lines journaled between that snapshot and the stop (a
    sign-out, say) don't stop the reuse: they are exactly what restore.finalise
    replays. Raises CollectError when there is no such snapshot for this
    realm_id, or when health says the realm's journal head is not intact
    (`journal_head_ok` false)."""
    realm = row["realm"]
    _latest, record = stand_in(backups.store, realm, row["realm_id"])
    if record is None:
        raise CollectError(f"Realm {realm} (store_not_migrated) has no pre-upgrade snapshot from the last identity "
                           f"image switch to stand in for it. {STOPS} "
                           f"Restore the realm first: sudo boxmunge-server identity restore {realm} "
                           f"<snapshot>, or roll the box back to the release it ran before.")
    if head_ok is not True:
        raise CollectError(f"Realm {realm} (store_not_migrated) reports journal_head_ok {head_ok!r}, not true: its "
                           f"journal can't be shown intact. {STOPS} "
                           f"Treat it as a security signal; see boxmunge health for the fix.")
    return record


def _check_extends(backups: Backups, record: dict) -> None:
    """The journal copy just exported for `record`'s realm holds the head the snapshot
    attests (seq and hash): the reused snapshot and the journal finalise will replay
    are one history. Raises CollectError otherwise."""
    realm, head = record["realm"], record["journal_head"]
    latest = [r for r in backups.store.journal_records(realm) if r["role"] == "latest"]
    problem = None
    if any(e["realm"] == realm and e.get("kind") == BROKEN_COPY for e in backups.errors):
        problem = "the journal it just exported does not extend the last copy kept (truncated or changed)"
    elif len(latest) != 1:
        problem = f"there are {len(latest)} latest journal copies, not one"
    else:
        fd = backups.store.open_plain(backups.store.journals(realm), latest[0]["file"])
        try:
            parsed = parse(read_all(fd, latest[0]["file"]), latest[0]["file"])
        finally:
            os.close(fd)
        if head["seq"] != 0 and parsed.hashes.get(head["seq"]) != head["hash"]:
            problem = (f"its exported journal does not hold the snapshot's head (seq {head['seq']}, hash "
                       f"{head['hash'][:12]}…)")
    if problem:
        raise CollectError(f"Realm {realm} (store_not_migrated): {problem}, so its pre-upgrade snapshot of "
                           f"{record['taken_at']} can't stand in for it. {STOPS} "
                           f"See boxmunge health for the fix.")


def pre_upgrade_offline(backups: Backups, running_pin: str, realm_ids: dict[str, str],
                        progress: Callable[[str], None] = print) -> list[dict]:
    """The switch on to another release's image from one that doesn't come up healthy
    (a switch killed part-way, or a new image that never started; undoing the switch
    to it is switch_back's, which goes ahead regardless): nothing can be
    snapshotted through it, and nothing was served by it, so every realm reuses its
    snapshot from the switch to it, by the store_not_migrated rule. Only while that
    switch is `pending` or `failed`: an image whose switch finished has served, and
    its realms' snapshot would roll back everything since, so that is refused.
    `realm_ids` is realms.json's realm -> realm_id. Raises CollectError."""
    records = []
    for realm, realm_id in sorted(realm_ids.items()):
        latest, record = stand_in(backups.store, realm, realm_id)
        if latest is not None and latest["to"] == running_pin and latest.get("state", "done") == "done":
            raise CollectError(f"The identity service ({running_pin[:19]}…) isn't healthy, and it served realm "
                               f"{realm} after its switch finished, so the snapshot from that switch would roll "
                               f"back everything since. Nothing was switched. Read docker logs boxmunge-idp-admin "
                               f"and fix the service, or restore the realm from its latest daily snapshot and "
                               f"journal: sudo boxmunge-server identity restore {realm} <snapshot>.")
        if latest is None or latest["to"] != running_pin or record is None:
            raise CollectError(f"The identity service ({running_pin[:19]}…) isn't healthy, so realm {realm} can't "
                               f"be snapshotted, and no snapshot from the switch to that image stands in for it. "
                               f"Nothing was switched. Read docker logs boxmunge-idp-admin, then restore the realm "
                               f"(sudo boxmunge-server identity restore {realm} <snapshot>) or fix the service.")
        progress(f"Realm {realm}: the identity service isn't healthy; reusing the pre-upgrade snapshot of "
                 f"{record['taken_at']}")
        records.append(record)
    return records


def pre_upgrade(backups: Backups, for_pin: str, progress: Callable[[str], None] = print) -> list[dict]:
    """Before an identity image switch (contract §9.4): `export.snapshot` of every
    realm, then `journal.export` at once, then the heads off-box. A
    `store_not_migrated` realm reuses its snapshot from the last switch
    (_reusable); `store_too_new`, `journal_too_new` and `start_up_failed` (every op on it is
    refused, and it may have served since its last snapshot) stop it, and so
    does a realm awaiting finalise, whose copy has no place in its journal. Any
    failure raises: the switch must not go ahead without every realm covered (the one
    exception is switch_back). Snapshots without the journal copy that follows them are
    removed again before it raises, and what the run queued for the off-box store is
    kept in state.json for the next one."""
    listed = backups.idp.call("realm.list", {})["realms"]
    blocked = [f"{r['realm']} ({r['state']})" for r in listed if r["state"] in BLOCKERS]
    if blocked:
        raise CollectError(f"Realm {', '.join(blocked)} can't be snapshotted. {STOPS} See boxmunge health for the fix.")
    waiting = [r["realm"] for r in listed if r["state"] == "awaiting_finalise"]
    if waiting:
        raise _unfinished(backups, waiting[0])
    heads = {}
    if any(r["state"] == "store_not_migrated" for r in listed):
        heads = {r["realm_id"]: r["journal_head_ok"] for r in backups.idp.call("health", {})["realms"]}
    with backups.store.lock(LOCK_WAIT, "the pre-upgrade identity snapshots"):
        state = backups.store.read_json(STATE, empty_state())
        earlier = state["errors"]
        backups.load(state)

        def save(**fields) -> None:
            backups.dump(state)
            state.update(errors=earlier + backups.errors, **fields)
            backups.store.write_json(STATE, state)

        taken: list[dict] = []
        try:
            records = _snapshot_all(backups, listed, heads, for_pin, progress, taken)
        except Exception as exc:  # noqa: BLE001 -- raised again, once nothing half-done is left
            try:
                _discard(backups, taken)
                save()
            except Exception as again:  # noqa: BLE001
                raise CollectError(f"{exc} Clearing what the unfinished snapshots left failed too: {again}") from exc
            raise
        save()      # the off-box queue, before a copy that may be cut off
        problem = backups.ship()
        save(sync_error=problem, sync_warnings=backups.warnings)
        for i, row in enumerate(listed):
            if row["state"] == "store_not_migrated":
                _check_extends(backups, records[i])
    if problem:
        raise OffboxError(f"{problem} {STOPS}")
    return records


def _snapshot_all(backups: Backups, listed: list[dict], heads: dict[str, bool | None], for_pin: str,
                  progress: Callable[[str], None], taken: list[dict]) -> list[dict]:
    """pre_upgrade's record of each `listed` realm, in order, then every journal; the ones made here go in `taken`."""
    records = []
    for i, row in enumerate(listed, start=1):
        if row["state"] == "store_not_migrated":
            record = _reusable(backups, row, heads[row["realm_id"]])
            progress(f"Realm {row['realm']}: data unchanged since the pre-upgrade snapshot of "
                     f"{record['taken_at']}; reusing it")
        else:
            progress(f"Snapshotting realm {i} of {len(listed)}: {row['realm']}…")
            try:
                record = backups.snapshot(row["realm"], "pre-upgrade", for_pin)
            except ExportRefused as exc:
                raise CollectError(f"{exc} {STOPS} The identity service goes on running on its present image. Once "
                                   f"the realm can be snapshotted, run: sudo boxmunge-server upgrade --apply") from exc
            except IdentityRefusal as exc:
                if exc.code != ADMIN_STARTING:
                    raise
                raise CollectError(f"The identity service can't check realm {row['realm']}'s data at the moment, so "
                                   f"it can't be snapshotted. {STOPS} The service keeps trying, and boxmunge health "
                                   f"shows the reason. Once it no longer reports the realm, run: sudo "
                                   f"boxmunge-server upgrade --apply") from exc
            taken.append(record)
        records.append(record)
    exported = backups.export_journals({r["realm_id"]: r["realm"] for r in listed})
    missing = [r["realm"] for r in listed if r["realm"] not in exported]
    if missing:
        why = {realm: f"Realm {realm}'s journal was not in the export." for realm in missing}
        why.update({e["realm"]: e["message"] for e in backups.errors if e["realm"] in why})
        raise CollectError(f"{' '.join(why.values())} {STOPS}")
    return records


def _unfinished(backups: Backups, realm: str) -> CollectError:
    """Why a realm whose restore isn't finished stops the switch (no copy of it is a restore
    point), with the command: from the newest snapshot kept here whose place in the journal
    is known, else the newest."""
    records = backups.store.snapshot_records(realm)
    command = f"sudo boxmunge-server identity restore {realm}"
    if records:
        best = ([r for r in records if "taken_seq" in r] or records)[-1]
        fix = (f"Finish it with: {command} {best['file']} (the newest snapshot that fits; if you were restoring "
               f"another one, name that instead).")
    else:
        fix = (f"No snapshot of it is kept on this box; {command} lists the off-box ones. Restore the realm from "
               f"one of them.")
    return CollectError(f"Realm {realm} is paused until a restore of it is finished, so it can't be snapshotted. "
                        f"{STOPS} {fix}")


def _discard(backups: Backups, taken: list[dict]) -> None:
    """Remove `taken` (no journal copy as new follows them) and what the identity service
    left in the export directory: files named in an answer that was refused are collected
    by nobody. Only under the store's lock, which every user of that directory holds."""
    for record in taken:
        backups.store.remove(backups.store.snapshots(record["realm"]), record["file"])
    for name in backups.export.names():
        backups.export.remove_name(name, missing_ok=True)
