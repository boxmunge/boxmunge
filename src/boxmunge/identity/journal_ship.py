# SPDX-License-Identifier: Apache-2.0
"""The identity journal-shipping tick (contract v1 §6.18), root, every 5 minutes.

Each tick reads `health` and:
- takes a daily snapshot of each realm whose last one is 24 h old (always
  followed by `journal.export`, A1);
- runs `journal.export` when any realm's `journal_last_seq` has moved past
  the last exported value, or 24 h have passed since the last export, so a
  revocation is off the box within the 15-minute bound;
- applies the local retention rules, then copies everything new off-box.

What it did is in the state record (backup_store `state.json`), which root's
health check reads: the last export, each realm's exported head and last
snapshot, retention errors, failed snapshots, and an off-box copy that
failed. Health itself never exports. The systemd unit runs only on a box
with identity in use (its ConditionPathExists names realms.json).
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup import (
    NOT_READY, STATE, Backups, CollectError, empty_state, parse_time, rfc3339)
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.root_dir import RootDirError

SNAPSHOT_EVERY = timedelta(hours=24)
EXPORT_EVERY = timedelta(hours=24)
NO_OFFBOX_WARNING = ("No off-box destination is configured (backup_remote), so the identity journals are kept "
                     "on this box only: a restore onto a rebuilt box will need accept_journal_gap and loses "
                     "revocations made after the last backup copied elsewhere.")


def _due(stamp: str | None, now: datetime, every: timedelta) -> bool:
    return stamp is None or now - parse_time(stamp) >= every


def tick(backups: Backups) -> tuple[dict, list[str]]:
    """One run; (the state written, lines for the journal). Snapshot and export
    failures are recorded per realm and the rest still runs."""
    now = backups.now()
    state = backups.store.read_json(STATE, empty_state())
    backups.unshipped = list(state["unshipped"])
    backups.offbox_latest = dict(state["offbox_latest"])
    backups.uploaded = set(state["uploaded"])
    lines: list[str] = []
    failures: list[dict] = []
    health = backups.idp.call("health", {})
    by_id = {r["realm_id"]: r["realm"] for r in health["realms"]}
    known = state["realms"]
    snapped = False
    for row in health["realms"]:
        entry = known.setdefault(row["realm"], {"realm_id": row["realm_id"], "exported_seq": None,
                                                "exported_hash": None, "exported_at": None, "snapshot_at": None})
        if row["state"] in NOT_READY or not _due(entry["snapshot_at"], now, SNAPSHOT_EVERY):
            continue
        try:
            record = backups.snapshot(row["realm"], "daily")
        except (IdentityRefusal, CollectError, RootDirError, OSError) as exc:
            failures.append({"realm": row["realm"], "message": f"The daily snapshot failed: {exc}"})
            continue
        entry["snapshot_at"], snapped = rfc3339(now), True
        lines.append(f"Snapshot of realm {row['realm']}: {record['file']}.")
    advanced = [r["realm"] for r in health["realms"]
                if known[r["realm"]]["exported_seq"] is None or r["journal_last_seq"] > known[r["realm"]]["exported_seq"]]
    if snapped or advanced or _due(state["last_export_at"], now, EXPORT_EVERY):
        backups.errors = []
        try:
            exported = backups.export_journals(by_id)
        except (IdentityRefusal, CollectError, JournalCopyError, RootDirError, OSError) as exc:
            failures.append({"realm": None, "message": f"journal.export failed: {exc}"})
        else:
            state["last_export_at"] = rfc3339(now)
            state["errors"] = backups.errors
            for realm, entry in known.items():
                if realm in exported:
                    entry.update(exported_seq=exported[realm]["seq"], exported_hash=exported[realm]["hash"],
                                 exported_at=rfc3339(now))
            lines.append(f"Exported the identity journals ({', '.join(advanced) or 'daily copy'}).")
    for removed in backups.prune():
        lines.append(f"Pruned {removed}.")
    before = len(backups.errors)
    state["sync_error"] = backups.ship()
    state["errors"] = state["errors"] + backups.errors[before:]
    state.update(unshipped=backups.unshipped, failures=failures, offbox=backups.offbox.configured,
                 offbox_latest=backups.offbox_latest, uploaded=sorted(backups.uploaded))
    backups.store.write_json(STATE, state)
    if not backups.offbox.configured:
        lines.append(NO_OFFBOX_WARNING)
    return state, lines


def read_state(store) -> dict:
    """The last tick's record, for root's health check."""
    return store.read_json(STATE, empty_state())


def main() -> int:
    import os

    from boxmunge.commands.identity_ensure import admin_client
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.offbox import from_config
    from boxmunge.log import log_error
    from boxmunge.paths import BoxPaths
    if os.geteuid() != 0:
        print("The identity journal tick runs as root (boxmunge-identity-journal.service).", file=sys.stderr)
        return 1
    paths = BoxPaths()
    store = Store(paths, AgeCipher(paths))
    backups = Backups(paths, admin_client("operator:supervisor"), store, from_config(paths),
                      now=lambda: datetime.now(timezone.utc))
    state, lines = tick(backups)
    for text in lines:
        print(text)
    problems = [f["message"] for f in state["failures"]] + [e["message"] for e in state["errors"]]
    if state["sync_error"]:
        problems.append(state["sync_error"])
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
        log_error("identity-backup", problem, paths)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
