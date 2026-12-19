# SPDX-License-Identifier: Apache-2.0
"""Apid admission and worker verification for installed plugins.

Only apid has the signing key. Workers have its public key, current root-owned
grants and credential/session readers. Queue ownership is not authority.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import hashlib
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from boxmunge.api.admission import canonical
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plans import resolution_lock, require_plugin_plan
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.plugin_permissions import enforce
from boxmunge.api.principal import Principal, Tier, refusal
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.security_ceremony import (SECURITY_READS, SESSION_CALLS, SINGLE_USE,
                                            consume as consume_security, session_read)
from boxmunge.api.sessions import Sessions
from boxmunge.api.webauthn import VerificationError, decode, encode
from boxmunge.fileutil import LockError
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError


@dataclass(frozen=True)
class Authorized:
    execution: dict
    evidence: dict
    job_id: str | None = None


def signed_bytes(record: dict, execution: dict, evidence: dict) -> bytes:
    return canonical({"id": record["id"], "action": record["action"],
        "params": record["params"], "principal": record["principal"],
        "execution": execution, "authorization": evidence}).encode()


def seal(record: dict, approved: Authorized, key: Ed25519PrivateKey) -> dict:
    return {"execution": approved.execution, "authorization": approved.evidence,
            "signature": encode(key.sign(signed_bytes(record, approved.execution, approved.evidence)))}


ADMISSION_LIFETIME = 120


class PluginAuthorization:
    def __init__(self, paths: BoxPaths, grants: PluginGrants, ceremonies: Ceremonies,
                 sessions: Sessions, key: Ed25519PrivateKey) -> None:
        self.paths, self.grants, self.ceremonies, self.sessions, self.key = paths, grants, ceremonies, sessions, key

    def check(self, action: Action, params: dict, principal: Principal,
              approval: dict | None, proof: str | None) -> Authorized:
        grant = self.grants.authorize(principal, params)
        enforce(self.paths, grant, action.name, params)
        if action.name in SECURITY_READS and approval is None:
            # Sensitive reads ride the passkey sign-in session; grant and flags were enforced above.
            return Authorized({}, {'session': session_read(self.sessions, action.name, principal, grant, proof),
                                   'credential': None})
        if action.name in SINGLE_USE:
            record = consume_security(self, principal, action.name, params, approval)
            return Authorized(record['payload']['plan'], {'session': None, 'credential': record['credential']})
        session_call = action.name in SESSION_CALLS
        if not session_call:
            require_plugin_plan(action.name)
        try:
            risk = Risk.LOW if session_call else action.risk_level(params, self.paths)
            if risk is Risk.HIGH:
                if not isinstance(approval, dict) or set(approval) != {"approval_id"}:
                    raise ActionError(ErrorCode.APPROVAL_REQUIRED,
                                      f"{action.name} needs a fresh passkey. Confirm the action in the UI.")
                record = self.ceremonies.approved(approval["approval_id"], principal, action.name, params)
                return Authorized(record["payload"]["plan"], {"revision": grant.revision,
                    "risk": "high", "credential": record["credential"], "session": None,
                    "approved_at": int(time.time()), "not_after": min(record["expires"], int(time.time()) + ADMISSION_LIFETIME)}, record["id"])
            if approval is not None:
                raise ActionError(ErrorCode.INVALID_PARAMS, "This action uses your login session. Omit approval.")
            session = self.sessions.consume(proof, principal.name, host=grant.host)
            if not session_call and action.resolve is None:
                raise ActionError(ErrorCode.UNAVAILABLE, "This action has no execution plan. Run it over SSH.")
            with resolution_lock(params, self.paths):
                plan = {} if session_call else action.resolve(params, self.paths)
            return Authorized(plan, {"revision": grant.revision, "risk": "low",
                                     "session": session["session"], "credential": None,
                                     "approved_at": int(time.time()), "not_after": int(time.time()) + ADMISSION_LIFETIME})
        except LockError as exc:
            raise ActionError(ErrorCode.BUSY, "This project is busy. Nothing was queued. Retry through the UI when the current operation finishes.") from exc
        except VerificationError as exc:
            raise ActionError(ErrorCode.APPROVAL_INVALID, str(exc)) from exc


def verify_worker(paths: BoxPaths, record: dict, plan: dict, action: Action, *,
                  grants: PluginGrants, public_key: Ed25519PublicKey,
                  sessions: Sessions) -> tuple[Principal, dict, dict]:
    try:
        if set(plan) != {"execution", "authorization", "signature"}:
            raise ValueError("missing apid signature")
        execution, evidence = plan["execution"], plan["authorization"]
        public_key.verify(decode(plan["signature"], maximum=64), signed_bytes(record, execution, evidence))
        # A private receipt binds the first successful verification to this
        # signed admission and this worker. Waiting for the project lock must
        # not spend the admission window; every call still checks revocation.
        from boxmunge.api import root_state
        receipt = None
        accepted = False
        if record.get("state") == "running" and record.get("worker") is not None:
            paths.job_lock(record["id"])  # validate before constructing a path
            receipt = root_state.path(paths, record["id"] + ".admission-claim.json")
            binding = canonical({"sha256": hashlib.sha256(canonical({"id": record["id"],
                "signature": plan["signature"], "worker": record["worker"]}).encode()).hexdigest()})
            saved = root_state.read(receipt, limit=256)
            if saved is not None and saved != binding:
                raise ValueError("admission claim belongs to another worker or signature")
            accepted = saved is not None
        now = time.time()
        if (type(evidence.get("approved_at")) is not int or type(evidence.get("not_after")) is not int
                or not 0 <= evidence["approved_at"] < evidence["not_after"]
                or evidence["approved_at"] > now
                or evidence["not_after"] > evidence["approved_at"] + ADMISSION_LIFETIME):
            raise ValueError("approval admission has invalid times; request a fresh action")
        if not accepted and now >= evidence["not_after"]:
            raise StateError("Plugin approval expired before this job was claimed. Nothing was run. Request the action again through the UI.")
        name = record["principal"].removeprefix("plugin:")
        grant = grants.get(name)
        principal = grant.principal
        why = refusal(principal, action.tier)
        if why or action.tier is not Tier.OPERATE or evidence["revision"] != grant.revision:
            raise ValueError(why or "plugin grant changed")
        params = json.loads(record["params"])
        current = grants.authorize(principal, params)
        enforce(paths, current, action.name, params)
        require_plugin_plan(action.name)
        risk = action.risk_level(json.loads(record["params"]), paths)
        if evidence["risk"] != risk.value:
            raise ValueError("action risk changed")
        if risk is Risk.HIGH:
            with exclusive_lock(PasskeyStore(paths).lock):
                if not any(key["credential_id"] == evidence["credential"] for key in PasskeyStore(paths)._read()):
                    raise ValueError("approval passkey was removed")
        else:
            sessions.active_id(evidence["session"], host=grant.host)
        if receipt is not None and not accepted:
            from boxmunge.fs_walk import open_dir_path
            import os
            directory = open_dir_path(receipt.parent)
            try:
                root_state._check(directory, root_state.OWNER, directory=True)
                root_state.prune_claims(directory)
            finally:
                os.close(directory)
            root_state.write(receipt, binding)
        return principal, execution, evidence
    except (ValueError, KeyError, TypeError, OSError, InvalidSignature, ActionError) as exc:
        raise StateError(f"Plugin admission is invalid or revoked ({exc}). Nothing was run. "
                         "Inspect plugin access over SSH and request the action again.") from exc
