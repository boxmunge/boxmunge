# SPDX-License-Identifier: Apache-2.0
"""The identity journal-shipping tick (contract v2 §6.18), root, every 5 minutes.

Each tick reads `health` and:
- takes a daily snapshot of each realm whose last one is 24 h old (always
  followed by `journal.export`, A1). It starts no further one after SNAPSHOT_BUDGET, and the
  next runs take the rest, oldest first: one may take over two minutes on a slow disk, and the
  export that follows them must keep its bound;
- runs `journal.export` when any realm's `journal_last_seq` has moved past
  the last exported value, a realm was retired since (its tombstone is in the
  instance journal, whose head the retire kept), or 24 h have passed since the last export, so a
  revocation is off the box within the 15-minute bound;
- applies the local retention rules, then copies everything new off-box.

What it did is in the state record (backup_store `state.json`), which root's
health check reads: the last export, each realm's exported head and last
snapshot, retention errors, failed snapshots, and an off-box copy that
failed. A failure stays on record until the same work succeeds: a run that did not get to it
marks it `not_retried`. Health itself never exports. While the identity service is finishing its
start-up work a run leaves snapshots and the export to the next one. After each run an
image switch left pending by that work is finished (switch_finish). The systemd unit runs only while the
identity service is enabled (its ConditionPathExists names the enablement link).
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from boxmunge.backup import BackupError
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup import Backups
from boxmunge.identity.backup_state import (
    NOT_READY, STATE, CollectError, UnnamedJournals, empty_state, parse_time, rfc3339)
from boxmunge.identity.backup_store import INSTANCE, BackupsBusy
from boxmunge.identity.idp_starting import STARTING, service_starting
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.restore_source import latest_journal
from boxmunge.identity.root_dir import RootDirError
from boxmunge.system_container import SystemContainerError

SKIPPED = "tick-skipped.json"
SNAPSHOT_EVERY = timedelta(hours=24)
EXPORT_EVERY = timedelta(hours=24)
SNAPSHOT_BUDGET = timedelta(minutes=5)
# age runs in the system container (SystemContainerError, BackupError for a missing key).
TICK_ERRORS = (IdentityRefusal, CollectError, JournalCopyError, RootDirError, OSError, SystemContainerError,
               BackupError)
# How the messages in `failures` begin: _work tells by them what failed (also in 0.14.0's records).
EXPORT_FAILED = "journal.export failed: "
STOPPED = "The identity backup run stopped: "
NO_OFFBOX_WARNING = ("No off-box destination is configured (backup_remote), so the identity journals are kept "
                     "on this box only: a restore onto a rebuilt box will need accept_journal_gap and loses "
                     "revocations made after the last backup copied elsewhere.")


def _due(stamp: str | None, now: datetime, every: timedelta) -> bool:
    return stamp is None or now - parse_time(stamp) >= every


def tick(backups: Backups) -> tuple[dict | None, list[str]]:
    """One run; (the state written, or None when skipped; lines for the journal). Snapshot and export
    failures are recorded per realm and the rest still runs; whatever stops a
    run is recorded in the state too, so health sees it. A run that finds the
    lock held (a restore, an off-box adopt or pre-upgrade snapshots) skips, and
    records since when in SKIPPED (beside state.json, which the holder owns), so
    health sees shipping paused; the next run that goes ahead clears it."""
    try:
        with backups.store.lock(0, "the identity journal tick"):
            if backups.store.root.has(SKIPPED):
                backups.store.root.remove_name(SKIPPED)
            return _tick(backups)
    except BackupsBusy as exc:
        skipped = backups.store.read_json(SKIPPED, {"since": None, "reason": None})
        skipped.update(since=skipped["since"] or rfc3339(backups.now()), reason=str(exc))
        backups.store.write_json(SKIPPED, skipped)
        return None, [f"Skipped: {exc}"]


def _work(failure: dict) -> str | None:
    """Which work a recorded failure is about: a realm's daily snapshot ("snapshot <realm>"), the
    "export" or the whole "run". None for what every run says afresh: `unnamed` journals, and a
    configuration that couldn't be read, which a run that started has read."""
    if failure["realm"] is not None:
        return f"snapshot {failure['realm']}"
    message = failure["message"]
    return "export" if message.startswith(EXPORT_FAILED) else "run" if message.startswith(STOPPED) else None


def _not_retried(earlier: list[dict], tried: set[str], realms: dict) -> list[dict]:
    """The earlier failures of work this run did not try, but for a realm that is gone."""
    return [{**f, "not_retried": True} for f in earlier
            if (work := _work(f)) is not None and work not in tried and (f["realm"] is None or f["realm"] in realms)]


def _tick(backups: Backups) -> tuple[dict, list[str]]:
    now = backups.now()
    state = {**empty_state(), **backups.store.read_json(STATE, empty_state())}   # `unnamed` is new in 0.14
    backups.load(state)
    lines: list[str] = []
    failures: list[dict] = []
    tried: set[str] = set()     # the work (_work) this run did, whatever came of it
    try:
        _collect(backups, state, now, lines, failures, tried)
        for removed in backups.prune():
            lines.append(f"Pruned {removed}.")
    except TICK_ERRORS as exc:
        tried.add("run")
        failures.append({"realm": None, "message": f"{STOPPED}{exc}"})
    if "export" not in tried:
        state["errors"] = [{**e, "not_retried": True} for e in state["errors"]]
    if state["unnamed"]:        # said at every run until an export names them
        failures.append({"realm": None, "message": state["unnamed"]["message"],
                         **({} if "export" in tried else {"not_retried": True})})
    failures += _not_retried(state["failures"], tried, state["realms"])
    before = len(backups.errors)
    state["sync_error"] = backups.ship()
    state["errors"] = state["errors"] + backups.errors[before:]
    backups.dump(state)
    state.update(failures=failures, sync_warnings=backups.warnings)
    backups.store.write_json(STATE, state)
    if not backups.offbox.configured:
        lines.append(NO_OFFBOX_WARNING)
    return state, lines


def _instance_behind(backups: Backups, state: dict) -> bool:
    """A retire kept an instance-journal head no kept copy reaches yet. Once an export found
    the journal without it (an error in `state`), the daily export checks again; a loss the
    owner accepted since is followed at once."""
    if backups.store.loss_unsettled():
        return True
    head, copy = backups.store.head(INSTANCE), latest_journal(backups.store, INSTANCE)
    return head is not None and head["seq"] > (copy["last_seq"] if copy else 0) \
        and not any(e["realm"] == INSTANCE for e in state["errors"])


def _snapshots(backups: Backups, state: dict, rows: list[dict], now: datetime, lines: list[str],
               failures: list[dict], tried: set[str]) -> bool:
    """The daily snapshots that are due, within SNAPSHOT_BUDGET; whether any was taken. A realm
    whose snapshot failed in the last run comes after the others, so slow failures never keep
    the rest waiting."""
    known, failed = state["realms"], {f["realm"] for f in state["failures"]}
    # A realm `starting` by itself (idp_starting) is snapshotted by the next run that finds it ready.
    due = [r["realm"] for r in rows if r["state"] not in (*NOT_READY, STARTING)
           and _due(known[r["realm"]]["snapshot_at"], now, SNAPSHOT_EVERY)]
    due.sort(key=lambda realm: (realm in failed, known[realm]["snapshot_at"] or ""))
    snapped = False
    for i, realm in enumerate(due):
        if backups.now() - now >= SNAPSHOT_BUDGET:
            lines.append(f"Snapshots took over {SNAPSHOT_BUDGET.seconds // 60} minutes, so the next runs take the "
                         f"rest: {', '.join(due[i:])}.")
            break
        tried.add(f"snapshot {realm}")
        try:
            record = backups.snapshot(realm, "daily")
        except TICK_ERRORS as exc:
            failures.append({"realm": realm, "message": f"The daily snapshot failed: {exc}"})
            continue
        known[realm]["snapshot_at"], snapped = rfc3339(now), True
        lines.append(f"Snapshot of realm {realm}: {record['file']}.")
    return snapped


def _collect(backups: Backups, state: dict, now: datetime, lines: list[str], failures: list[dict],
             tried: set[str]) -> None:
    health = backups.idp.call("health", {})
    if service_starting(health):
        lines.append("The identity service is still finishing its start-up work: the next run takes what is due.")
        return
    by_id = {r["realm_id"]: r["realm"] for r in health["realms"]}
    known = state["realms"]
    for row in health["realms"]:
        known.setdefault(row["realm"], {"realm_id": row["realm_id"], "exported_seq": None,
                                        "exported_hash": None, "exported_at": None, "snapshot_at": None})
    snapped = _snapshots(backups, state, health["realms"], now, lines, failures, tried)
    advanced = [r["realm"] for r in health["realms"]
                if known[r["realm"]]["exported_seq"] is None or r["journal_last_seq"] > known[r["realm"]]["exported_seq"]]
    # A realm health no longer lists was retired: its tombstone is a new line in the
    # instance journal, which health doesn't report, so the export is due now.
    retired = sorted(set(known) - {r["realm"] for r in health["realms"]})
    owed = any(_work(f) == "export" for f in state["failures"])     # the last one failed
    tried.add("run")
    if not (snapped or advanced or retired or owed or _instance_behind(backups, state)
            or _due(state["last_export_at"], now, EXPORT_EVERY)):
        return
    tried.add("export")
    backups.errors = []
    try:
        exported = backups.export_journals(by_id)
    except UnnamedJournals as exc:      # the others were stored: recorded as far as it got
        state["unnamed"] = {"realm_ids": exc.realm_ids, "message": str(exc)}
        exported = exc.exported
    except TICK_ERRORS as exc:
        failures.append({"realm": None, "message": f"{EXPORT_FAILED}{exc}"})
        return
    else:
        state["unnamed"] = None
    state["last_export_at"] = rfc3339(now)
    state["errors"] = backups.errors
    for realm, entry in known.items():
        if realm in exported:
            entry.update(exported_seq=exported[realm]["seq"], exported_hash=exported[realm]["hash"],
                         exported_at=rfc3339(now))
    for realm in retired:
        del known[realm]        # its tombstone is in the instance copy just exported
    why = [r for r in advanced if r in exported] + [f"{realm} retired" for realm in retired]
    lines.append(f"Exported the identity journals ({', '.join(why) or 'daily copy'}).")


def record_failure(store, message: str) -> None:
    """A run that couldn't start (its configuration can't be read): recorded for health, before
    the failures of the work it didn't get to."""
    with store.lock(0, "the identity journal tick"):
        state = store.read_json(STATE, empty_state())
        state["failures"] = [{"realm": None, "message": message},
                             *_not_retried(state["failures"], set(), state["realms"])]
        store.write_json(STATE, state)


def read_state(store) -> dict:
    """The last tick's record, for root's health check, with `skipped_since`: when runs
    started skipping because the lock was held (None while they run)."""
    state = store.read_json(STATE, empty_state())
    state["skipped_since"] = store.read_json(SKIPPED, {"since": None, "reason": None})["since"]
    return state


def _finish_switch(backups: Backups) -> list[str]:
    """finish_pending, its lines printed; what stopped it, if anything did."""
    from boxmunge.identity import service
    from boxmunge.identity.switch_finish import finish_pending
    try:
        for text in finish_pending(backups, service.Docker()):
            print(text)
    except service.start_errors() as exc:
        return [f"The last identity image switch could not be recorded as finished: {exc}"]
    return []


def main() -> int:
    import os

    from boxmunge.commands.identity_ensure import admin_client
    from boxmunge.config import ConfigError
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.offbox import from_config
    from boxmunge.identity.offbox_seal import Sealer
    from boxmunge.log import log_error
    from boxmunge.paths import BoxPaths
    if os.geteuid() != 0:
        print("The identity journal tick runs as root (boxmunge-identity-journal.service).", file=sys.stderr)
        return 1
    paths = BoxPaths()
    store = Store(paths, AgeCipher(paths))
    try:
        offbox = from_config(paths)
    except ConfigError as exc:
        problem = f"The identity backups didn't run: boxmunge.yml can't be read ({exc})."
        try:
            record_failure(store, problem)
        except BackupsBusy as busy:     # a restore or adopt holds the state; the error is still logged
            print(f"WARNING: {busy}", file=sys.stderr)
        print(f"ERROR: {problem}", file=sys.stderr)
        log_error("identity-backup", problem, paths)
        return 1
    backups = Backups(paths, admin_client("operator:supervisor"), store, offbox, Sealer(paths),
                      now=lambda: datetime.now(timezone.utc))
    state, lines = tick(backups)
    for text in lines:
        print(text)
    if state is None:
        return 0
    for warning in state["sync_warnings"]:
        print(f"WARNING: {warning}", file=sys.stderr)
    unfinished = _finish_switch(backups)
    for failure in state["failures"]:
        if failure.get("not_retried"):      # logged as an error by the run it happened in
            print(f"WARNING: Not retried in this run, so still on record: {failure['message']}", file=sys.stderr)
    problems = (unfinished + [f["message"] for f in state["failures"] if not f.get("not_retried")]
                + [e["message"] for e in state["errors"]])
    if state["sync_error"]:
        problems.append(state["sync_error"])
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
        log_error("identity-backup", problem, paths)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
