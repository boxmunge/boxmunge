# SPDX-License-Identifier: Apache-2.0
"""The identity service's own words for an operation in progress and a record it can't read (contract 2.12)."""
from __future__ import annotations

INNER = "/var/lib/niobiumm/witness/rlm_x.intent"
DENIED = f"{INNER}: Permission denied (os error 13)"
BAD = f"{INNER}: not a JSON object with a string op, within the size an intent may have"
OLD = {"code": "intent_open", "message": "An interrupted operation is being resumed."}
RETIRE = {"code": "intent_open", "message": (
    "An interrupted operation waits and is not retried automatically: Its realm.tombstone stopped after the realm "
    "stopped being served and before the tombstone was recorded: the realm is offline and not tombstoned. Run "
    "realm.tombstone again to finish it.")}
WAITS = {"code": "intent_open", "message": (
    "An interrupted operation waits and is not retried automatically: It is a restore.finalise, which resumes only "
    "when it is called again. Run restore.finalise again with the same arguments; it resumes where it stopped.")}


def running(op: str) -> dict:
    return {"code": "intent_open", "message": f"An interrupted {op} is being resumed."}


def unreadable(cause: str) -> dict:
    """As the service words it: its fix gives the owner by the numbers inside its container."""
    fix = ("The record is not a valid intent record: with the containers stopped, put it back from a backup of the "
           "witness directory, or remove it (the operation it records is then not finished).") if cause == BAD else (
        "With the containers stopped, give the witness directory owner 64103, group 64100 and mode 2750 "
        "(chown 64103:64100; chmod 2750), and the record mode 0640.")
    return {"code": "intent_unreadable", "message": (
        "Admin's record of an operation in progress can't be read, so whether one is open is unknown: front refuses "
        "sign-ins, sessions and token grants in this realm, and admin can't finish the operation, until it can be read "
        f"({cause}). {fix}")}


TAMPERED = {"code": "store_schema_tampered", "message": (
    "The realm's store failed its checks (a damaged store, or a -wal that doesn't belong to it; restore.finalise names "
    "which), so the realm is awaiting finalise.")}
