# SPDX-License-Identifier: Apache-2.0
"""Identity health: are the journals leaving the box, and are disabled roles about to be purged?

Reads shipping only through journal_ship.read_state (the record is root's);
it never exports, ships or purges.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from boxmunge.health_checks.identity_findings import Findings, as_root, logs, utc
from boxmunge.identity.journal_ship import EXPORT_EVERY
from boxmunge.identity.service import JOURNAL_UNIT

LATE_AFTER = timedelta(minutes=15)       # a revocation must be off the box within this
# Nothing copied for this long: a dead box would lose revocations. The export is due every
# EXPORT_EVERY; the margin covers the shipping timer and the health tick running out of phase.
DEAD_AFTER = EXPORT_EVERY + timedelta(hours=1)
PURGE_AFTER = timedelta(days=30)
PURGE_WARN = timedelta(days=7)
_LOGS = logs(JOURNAL_UNIT)


def shipping_findings(state: dict, rows: dict[str, dict], now: datetime, found: Findings) -> None:
    """`state` is journal_ship.read_state's record; `rows` the service's per-realm health rows."""
    exported = utc(state["last_export_at"]) if state["last_export_at"] else None
    if exported is None:
        found.add("warn", "The identity journals have not been copied yet.",
                  f"the shipping timer runs every five minutes; if this stays, {_LOGS}")
    elif now - exported > DEAD_AFTER:
        found.add("error", f"No identity journal was copied for more than {DEAD_AFTER.total_seconds() / 3600:g} "
                           f"hours (the last was at {state['last_export_at']}), so revocations would be lost "
                           f"with this box.",
                  _LOGS)
    unnamed = (state.get("unnamed") or {}).get("message")
    for failure in state["failures"]:
        # Work the last run did not get to, because the service was starting, say. A rollback
        # cures none of it, so it is an error only while the last try is known to have failed.
        # `unnamed` is looked at only by an export: it stays an error on the runs between.
        waits = failure.get("not_retried", False) and failure["message"] != unnamed
        status, later = ("warn", " It was not retried yet: the last run did not get to it.") if waits else ("error", "")
        # A refusal carries its own fix ("... Fix: ..."): one Fix per finding, the specific one.
        message, sep, fix = failure["message"].rpartition(" Fix: ")
        if sep:
            found.add(status, message + later, fix)
        else:
            found.add(status, failure["message"] + later, _LOGS)
    for error in state["errors"]:
        if error["seq"] is None:        # about no one copy: the message names the realm and its own fix
            message, _, fix = error["message"].rpartition(" Fix: ")
            found.add("error", message, fix)
            continue
        found.add("error", f"Journal copy of realm {error['realm']} at entry {error['seq']}: {error['message']}",
                  "keep every copy as it is and follow the steps in the message")
    if state["sync_error"]:
        found.add("warn", f"Copying identity backups off the box failed: {state['sync_error']}",
                  "check backup_remote in boxmunge.yml and the remote; the next run tries again")
    for warning in state["sync_warnings"]:
        found.add("warn", warning, "no action is needed unless the remote keeps growing; its own lifecycle "
                                   "rules remove old copies")
    for owner in sorted(state["offbox_extra"]):
        found.add("warn", f"Extra off-box copies of {owner.split('/')[0]} are kept beside the usual ones.",
                  "compare them and, if they are expected, adopt them: see the error above")
    if state["skipped_since"] and now - utc(state["skipped_since"]) > LATE_AFTER:
        found.add("warn", f"Identity journal shipping has been paused since {state['skipped_since']}: a restore, "
                          f"off-box adopt or pre-upgrade snapshot holds the backup lock.",
                  "it resumes by itself when that step finishes")
    for name, row in sorted(rows.items()):
        shipped = state["realms"].get(name, {}).get("exported_seq")
        head = state["offbox_head"].get(name)
        if head is not None and row["journal_last_seq"] is not None and head["seq"] > row["journal_last_seq"]:
            found.add("error", f"Realm {name}'s journal ends at entry {row['journal_last_seq']}, but the off-box "
                               f"copy has entry {head['seq']}: entries were lost on this box.",
                      f"treat it as a security signal: restore the realm from its last snapshot: "
                      f"{as_root(f'boxmunge-server identity restore {name}')}")
        last = row["journal_last_seq"]
        behind = last is not None and (shipped is None or last > shipped)
        if behind and row["journal_last_at"] and now - utc(row["journal_last_at"]) > LATE_AFTER:
            found.add("warn", f"Realm {name}'s newest journal entries (since {shipped or 0}) are more than 15 minutes "
                              f"from being copied.", _LOGS)


def purge_findings(name: str, status: dict, journal_last_at: str | None, now: datetime, found: Findings) -> None:
    """Disabled roles are purged 30 days after disabling; the owner is told 7 days ahead."""
    if journal_last_at and now < utc(journal_last_at):
        found.add("warn", f"The box clock is behind the newest entry in realm {name}'s journal, so role "
                          f"purges are held back.", "check the box's time (timedatectl) and its time sync")
    due = sorted((r["name"], utc(r["disabled_at"]) + PURGE_AFTER) for r in status["roles"]
                 if r["state"] == "disabled" and utc(r["disabled_at"]) + PURGE_AFTER - now <= PURGE_WARN)
    if due:
        roles = ", ".join(f"{role} on {when:%Y-%m-%d}" for role, when in due)
        found.add("warn", f"Disabled roles in realm {name} will be purged with their assignments: {roles}.",
                  f"to keep one, declare it again in a project's identity: roles and deploy; "
                  f"to purge now, {as_root(f'boxmunge-server identity prune {name}')}")
