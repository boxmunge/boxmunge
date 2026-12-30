# SPDX-License-Identifier: Apache-2.0
"""Identity health: a realm's operation in progress (`intent_open`), and a record of one that
can't be read (`intent_unreadable`, contract 2.12).

A running operation is reported like an interrupted one, so the first look only notes it.
From contract 2.12 `intent_open` names the operation; before, its message names none.
Everything here is a warning: a new error in probation rolls the upgrade back, and that
finishes no operation and mends no record.
"""
from __future__ import annotations

import re
from pathlib import Path

from boxmunge import safe_text
from boxmunge.health_checks.identity_findings import Findings, as_root
from boxmunge.identity import host_paths
from boxmunge.identity.idp_starting import STARTING

OPEN, UNREADABLE = "intent_open", "intent_unreadable"
RESTORE, RETIRE, FLUSH = "restore.finalise", "realm.tombstone", "flush"
RUNNING = re.compile(r"An interrupted ([a-z_]+(?:\.[a-z_]+)*) is being resumed")
CAUSE = re.compile(r"\((/.+?)\)\. ")   # the file and why, in intent_unreadable's message
MESSAGE = 1000   # characters: the cause stands near the end of a long message
REFUSED = "deploys, invites and other changes to the realm are refused"
RESTORE_ENDS_BY_HAND = "The open operation is a restore, which nothing finishes by itself."


def _message(row: dict, code: str) -> str | None:
    return next((safe_text.line(w["message"], MESSAGE) for w in row["warnings"] if w["code"] == code), None)


def _op(message: str) -> str | None:
    """The operation `intent_open` names; None from a service before contract 2.12."""
    running = RUNNING.match(message)
    if running is not None:
        return None if running[1] == "operation" else running[1]
    return next((op for op in (RESTORE, RETIRE) if op in message), None)


def said(row: dict) -> str:
    """What the service says about the realm's open operation, to end a finding with; "" without one."""
    message = _message(row, OPEN)
    return "" if message is None else f" It says: {message}"


def restore_open(row: dict) -> bool:
    message = _message(row, OPEN)
    return message is not None and _op(message) == RESTORE


def half_retired(row: dict) -> tuple[str, str] | None:
    """A retire that stopped after the realm went offline: what is wrong, and the fix. Without this
    the realm reads as awaiting finalise, whose fix (a restore) the service refuses here."""
    message = _message(row, OPEN)
    if message is None or _op(message) != RETIRE:
        return None
    if row["state"] != "awaiting_finalise" and RUNNING.match(message):
        return None     # still served: the retire has only begun, or its next start undoes it
    name = row["realm"]
    return (f"Realm {name} is offline: retiring it began and has not finished.{said(row)}",
            f"if a retire is running now, wait for it; otherwise "
            f"{as_root(f'boxmunge-server identity retire {name}')} again to finish it. The realm can't be put back")


def unreadable(row: dict, record: Path) -> tuple[str, str] | None:
    """The realm's record can't be read: what that does, and the fix. For a record whose owner and
    mode are as they should be (else identity_witness has said so, with the box's own numbers: the
    service's message gives those inside its container, so only its cause is quoted)."""
    message = _message(row, UNREADABLE)
    if message is None:
        return None
    cause = CAUSE.search(message)
    name = row["realm"]
    return (f"The identity service can't read {record}, its record of an operation in progress in realm {name}, so "
            f"it refuses sign-ins, sessions, token grants and changes in this realm. "
            f"It says: {cause[1] + '.' if cause else message}",
            f"look for disk errors first: {as_root('dmesg')}. Without any, the record is damaged: "
            f"{as_root(f'systemctl stop {host_paths.UNIT}; sudo mv {record} /root/; sudo systemctl start {host_paths.UNIT}')}"
            f". Sign-in pauses for every realm meanwhile. The operation it records stays unfinished, so do it "
            f"again (removing a member, say); if the realm then awaits finalise, "
            f"{as_root(f'boxmunge-server identity restore {name}')}")


def open_findings(row: dict, before: str | None, found: Findings) -> None:
    """An open operation of a realm that is ready or starting: a note, and a warning when the last
    health run (`before`, its detail) said the same."""
    message = _message(row, OPEN)
    if message is None or row["state"] not in ("ready", STARTING):
        return
    name, op = row["realm"], _op(message)
    if op == FLUSH and row["journal_pending"]:
        return     # reported as journal entries not yet written
    text = f"Realm {name} has an operation in progress ({op or 'the service does not name it'})"
    if before is None or text not in before:
        found.notes.append(f"{text}. That is normal while something is being changed.")
        return
    again = as_root(f"boxmunge-server identity restore {name} <snapshot>")
    restore = f"run the restore again (it may need two runs): {again} (without a snapshot it lists them). " \
              f"Everything since the snapshot is lost"
    if op == RESTORE:
        found.add("warn", f"{text}, as at the last check. {RESTORE_ENDS_BY_HAND} Until it is finished, {REFUSED}.{said(row)}",
                  f"if a restore of the realm is running now, wait for it; otherwise {restore}")
        return
    fix = (f"the service tries again by itself. If this is still here in ten minutes, "
           f"{as_root(f'docker logs {host_paths.CONTAINERS[1]}')} to see what stops it (a full disk, say)")
    if op is None:
        fix += f". A restore that was interrupted is never finished by itself: if there was one, {restore}"
    found.add("warn", f"{text}, as at the last check. Until it is finished, {REFUSED}, and someone whose access it "
                      f"removes may not be able to sign in.{said(row)}", fix)
