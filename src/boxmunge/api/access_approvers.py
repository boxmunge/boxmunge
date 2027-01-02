# SPDX-License-Identifier: Apache-2.0
"""Which passkeys may approve requests for access.

deploy's shell can enrol a passkey, and agents often hold a deploy key. So a
passkey approves access only after the supervisor account said so: by running
`ui enroll` itself, or by naming an enrolled one with `ui passkeys approver`.
Every enrolled passkey still signs in and approves dashboard actions as before.

An entry holds the passkey's id and a digest of its public key: an id alone is
the authenticator's own choice, so another key could be enrolled under it later.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from boxmunge.api import root_state
from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkeys import MAX_KEYS, PasskeyStore
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.webauthn import VerificationError
from boxmunge.state import StateError

FILE = "access-approvers.json"
SUPERVISOR = "operator:supervisor"
COMMAND = "sudo boxmunge-server ui passkeys approver"
NONE = ("No passkey on this box may approve requests for access yet. Choose one once, from the supervisor account: "
        f"{COMMAND} ID (ui passkeys list shows the ids). Or enroll a new one there: sudo boxmunge-server ui enroll")


def _digest(entry: dict[str, Any]) -> str:
    return hashlib.sha256(entry["public_key"].encode()).hexdigest()


def _read(paths) -> dict[str, str]:
    file = root_state.path(paths, FILE)
    try:
        raw = root_state.read(file, limit=128 * 1024)
        if raw is None:
            return {}
        doc = parse(raw)
        if (not isinstance(doc, dict) or set(doc) != {"version", "approvers"} or type(doc["version"]) is not int
                or doc["version"] != 1 or not isinstance(doc["approvers"], dict) or len(doc["approvers"]) > MAX_KEYS
                or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                       for digest in doc["approvers"].values())):
            raise ValueError("invalid shape or version")
        return doc["approvers"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise StateError(f"Cannot read {file}: {exc}. Nothing can be approved with a passkey until it is repaired "
                         "over SSH; sudo boxmunge-server access approve still works.") from exc


def _enrolled(paths) -> dict[str, str]:
    """Every enrolled passkey's id and digest. Call it without the passkey lock."""
    keys = PasskeyStore(paths)
    with root_state.lock(keys.lock):
        return {entry["credential_id"]: _digest(entry) for entry in keys._read()}


def listing(paths) -> list[str]:
    """The enrolled passkeys that may approve access."""
    enrolled = _enrolled(paths)
    return [id for id, digest in _read(paths).items() if enrolled.get(id) == digest]


def allow(paths, credential_id: str) -> None:
    """Let one enrolled passkey approve access. The caller is the supervisor's route."""
    with root_state.lock(root_state.path(paths, "access-approvers.lock")):
        enrolled = _enrolled(paths)
        if credential_id not in enrolled:
            raise VerificationError("Unknown passkey; use ui passkeys list to find its id.")
        kept = {id: digest for id, digest in _read(paths).items() if enrolled.get(id) == digest}
        params = {"credential_id": credential_id}
        audit = AuditLog(paths.audit_log, create=False)
        audit.append(audit_record(SUPERVISOR, "ui.passkeys_approver", "accepted", params=params))
        try:
            root_state.write(root_state.path(paths, FILE), canonical(
                {"version": 1, "approvers": kept | {credential_id: enrolled[credential_id]}}) + "\n")
        except BaseException:
            outcome(audit, paths, SUPERVISOR, "ui.passkeys_approver", "failed", params)
            raise
        outcome(audit, paths, SUPERVISOR, "ui.passkeys_approver", "succeeded", params)
