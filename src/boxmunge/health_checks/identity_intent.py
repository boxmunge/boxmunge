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
from boxmunge.health_checks import identity_witness
from boxmunge.health_checks.identity_findings import Findings, as_root
from boxmunge.identity import host_paths
from boxmunge.identity.idp_starting import STARTING

OPEN, UNREADABLE = "intent_open", "intent_unreadable"
RESTORE, RETIRE, FLUSH = "restore.finalise", "realm.tombstone", "flush"
RUNNING = re.compile(r"An interrupted ([a-z_]+(?:\.[a-z_]+)*) is being resumed")
MALFORMED = "not a valid intent record"   # in intent_unreadable's message, for a record that was read
CAUSE = re.compile(r"\((/.+?)\)\. ")   # the file and why, in intent_unreadable's message
MESSAGE = 1000   # characters: the cause stands near the end of a long message
REFUSED = "deploys, invites and other changes to the realm are refused"
ACCESS_RETURNS = ("Once the record is moved, sign-in works again, and that can include someone whose removal had not "
                  "finished, or an old client secret: have that removal ready to run again at once. To move it, ")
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


def _away(record: Path, to: str) -> str:
    """The commands that move a record away, after what that lets back in: the record is what keeps
    the realm refused, and it can't be read to say whose access was being removed."""
    return ACCESS_RETURNS + as_root(f"systemctl stop {host_paths.UNIT}; sudo mv {record} {to}; sudo systemctl start {host_paths.UNIT}")


def _without_it(name: str) -> str:
    """What is left to do once the record is out of the way: the service then knows of no operation."""
    return (f"Sign-in pauses for every realm meanwhile. The operation it records stays unfinished, so do it again "
            f"(removing a member, say, or retiring the realm); if the realm then awaits finalise and is not being "
            f"retired, "
            f"{as_root(f'boxmunge-server identity restore {name}')}")


def _let_it_read(name: str, record: Path, seen: identity_witness.Look) -> str:
    """The fix for a record the service got an error for, not a malformed one: it stays where it is
    while there is hope of reading it. After that only moving it helps: every start and every
    `restore.finalise` reads it first and stops at the error. It is renamed on the same disk, because
    a move to another one would have to read it."""
    owner, group, mode = host_paths.SERVICE_DIRS["witness"]
    ids = seen.ids(owner, group)
    needs = (f"{record.parent} needs owner {ids or f'{owner}:{group}, each plus the user-namespace offset of the box,'} "
             f"and mode {mode:04o}, and the record the same owner and mode {host_paths.WITNESS_FILE_MODE:04o}")
    if seen.failed is None:
        first = f"on the host the record's owner and mode let the part of the service that says this read it ({needs})"
    else:
        first = f"their owner and mode could not be checked on the host ({seen.failed}): {needs}"
        if ids is not None:
            first += f". To set the record's, {identity_witness.mend(ids, [record])}"
    aside = record.parent.parent / f"{record.name}.unreadable"
    return (f"{first}. Look for an access list too ({as_root(f'ls -ld {record.parent} {record}')} shows a + after the "
            f"mode where there is one) and for disk errors ({as_root('dmesg')}). Then {identity_witness.RESTART}. "
            f"Don't move the record away before that: it holds an operation that isn't finished. Only if the same "
            f"error is still there once the disk has been seen to and the service restarted, the record is lost. The "
            f"realm stays refused while it is there, and a restore stops at it too, so then it has to be moved. {_away(record, str(aside))}. "
            f"{_without_it(name)}, which loses everything since the snapshot")


def unreadable(row: dict, record: Path, seen: identity_witness.Look) -> tuple[str, str] | None:
    """The realm's record can't be read: what that does, and the fix, for a record of which the host
    look (`seen`) shows no wrong owner or mode. The service's message gives the owner as its container
    numbers it, so only its cause is quoted. Only a record that it calls malformed is moved away at once."""
    message = _message(row, UNREADABLE)
    if message is None:
        return None
    cause = CAUSE.search(message)
    name = row["realm"]
    fix = _let_it_read(name, record, seen) if MALFORMED not in message else \
        f"the record is damaged and has to be moved. {_away(record, '/root/')}. {_without_it(name)}"
    return (f"The identity service can't read {record}, its record of an operation in progress in realm {name}, so "
            f"it refuses sign-ins, sessions, token grants and changes in this realm. "
            f"It says: {cause[1] + '.' if cause else message}", fix)


def reading_fails(row: dict) -> bool:
    """The service got an error for the realm's record, so its other records may give one too."""
    message = _message(row, UNREADABLE)
    return message is not None and MALFORMED not in message


def refusal(row: dict, seen: identity_witness.Look) -> str | None:
    """What a realm refuses for its records or a half-finished retire, whatever its state says, in the
    words of its line in health; None when it refuses nothing for them."""
    name = row["realm"]
    problems = seen.of(name)
    if half_retired(row) is not None or any(p.front for p in problems) \
            or (_message(row, UNREADABLE) is not None and not seen.explains_unreadable(name)):
        return "sign-in refused"
    return "changes refused" if any(p.admin or p.changes for p in problems) else None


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
