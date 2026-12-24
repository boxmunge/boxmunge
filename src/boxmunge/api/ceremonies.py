# SPDX-License-Identifier: Apache-2.0
"""Purpose-bound, single-use enrollment, login and action challenges.

This service is an apid component, not an HTTP server. Its host and resource
checker must come from trusted platform configuration. It cannot enable
plugin operate calls until Invoker and live grant revalidation are wired.
"""
from __future__ import annotations

from contextlib import nullcontext

import hashlib
import hmac
import secrets
import time
from typing import Any, Callable

from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api import access_approvers
from boxmunge.api.param_tiers import param_tier_refusal
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.passkeys import PasskeyStore, _label, _operator
from boxmunge.api.plans import resolution_lock, require_plugin_plan
from boxmunge.api.principal import SUPERVISOR_VIA, Principal, PrincipalKind, Tier, refusal
from boxmunge.api.registry import Registry
from boxmunge.api.risk import Risk
from boxmunge.api.security_ceremony import SECURITY_READS, SETTINGS_OPERATIONS, WALL_OPERATIONS, approval_schema, plan as security_plan
from boxmunge.api.schema import validate
from boxmunge.api.webauthn import VerificationError, decode, encode, registration
from boxmunge.api import root_state
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name
from boxmunge.state import StateError
from boxmunge.ulid import generate_ulid

MAX_PENDING = 256
_FIELDS = {"id", "purpose", "challenge", "expires", "used", "status", "payload", "binding", "credential"}


def binding(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(payload).encode()).hexdigest()


def _enroller(payload: dict[str, Any]) -> Principal:
    """Who asked for an enrollment, with the route: supervisor, or a session of deploy."""
    if "via" not in payload:
        raise VerificationError("This enrollment is from before the last upgrade; run ui enroll over SSH again.")
    if payload["principal"].startswith("operator:"):
        return Principal.operator(payload["via"])
    return Principal.owner(payload["principal"], payload["via"], payload["credential"])


class Ceremonies:
    def __init__(self, paths: BoxPaths, rp_id: str, registry: Registry, *,
                 authorize_resource: Callable[[Principal, dict[str, Any]], None],
                 clock: Callable[[], float] = time.time) -> None:
        self.paths, self.rp_id, self.registry = paths, rp_id, registry
        self.authorize_resource, self.clock = authorize_resource, clock
        self.file, self.lock = root_state.path(paths, "ui-ceremonies.json"), root_state.path(paths, "ui-ceremonies.lock")
        self.keys = PasskeyStore(paths)
        from boxmunge.api.login_challenges import Logins
        self.logins = Logins(paths, rp_id, self.keys, clock)
        self._states_version, self._states_cache = object(), ()

    def _read(self) -> dict[str, dict[str, Any]]:
        try:
            text = root_state.read(self.file, limit=4 * 1024 * 1024)
            if text is None:
                return {}
            doc = parse(text)
            if (not isinstance(doc, dict) or set(doc) != {"version", "records"}
                    or type(doc["version"]) is not int or doc["version"] != 1
                    or not isinstance(doc["records"], dict) or len(doc["records"]) > MAX_PENDING):
                raise ValueError("invalid ceremony store shape/version")
            for key, record in doc["records"].items():
                if (not isinstance(record, dict) or set(record) != _FIELDS or record["id"] != key
                        or record["purpose"] not in ("enroll", "login", "approve")
                        or type(record["used"]) is not bool
                        or record["status"] not in ("pending", "approved")
                        or type(record["expires"]) is not int
                        or not isinstance(record["payload"], dict)
                        or not hmac.compare_digest(binding(record["payload"]), record["binding"])):
                    raise ValueError("invalid ceremony record/binding")
                if len(decode(record["challenge"], maximum=32)) != 32:
                    raise ValueError("invalid challenge size")
            return doc["records"]
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise StateError(f"Cannot read {self.file}: {exc}. Inspect the ceremony store "
                             "before restarting apid; no challenge was accepted.") from exc

    def _write(self, records: dict[str, dict[str, Any]]) -> None:
        text = canonical({"version": 1, "records": records}) + "\n"
        if len(text.encode()) > 4 * 1024 * 1024:
            raise VerificationError("Pending ceremony storage is full; wait two minutes and retry.")
        root_state.write(self.file, text)

    def _issue(self, purpose: str, payload: dict[str, Any], lifetime: int, *, before_issue=None) -> dict[str, Any]:
        payload = {**payload, "_rp_id": self.rp_id}
        with exclusive_lock(self.lock):
            now = int(self.clock())
            records = {key: record for key, record in self._read().items() if record["expires"] > now}
            quotas = {"approve": 128, "enroll": 32}
            if sum(r["purpose"] == purpose for r in records.values()) >= quotas[purpose]:
                raise VerificationError("This ceremony capacity is busy; wait two minutes and retry.")
            if payload.get("principal", "").startswith("plugin:") and sum(r["purpose"] == "approve" and
                    r["payload"].get("principal") == payload["principal"] for r in records.values()) >= 4:
                raise VerificationError("Four approvals are pending for this plugin; finish one or wait two minutes.")
            if before_issue is not None:
                before_issue()
            identifier = generate_ulid()
            record = {"id": identifier, "purpose": purpose, "payload": payload,
                      "binding": binding(payload), "challenge": encode(secrets.token_bytes(32)),
                      "expires": now + lifetime, "used": False, "status": "pending", "credential": None}
            audit = AuditLog(self.paths.audit_log, create=False)
            actor = payload.get("principal", "gate")
            metadata = {"id": identifier, "purpose": purpose}
            audit.append(audit_record(actor, "ui.challenge", "accepted", params=metadata))
            records[identifier] = record
            try:
                self._write(records)
            except BaseException:
                outcome(audit, self.paths, actor, "ui.challenge", "failed", metadata)
                raise
            outcome(audit, self.paths, actor, "ui.challenge", "succeeded", metadata)
            return record

    def enrollment(self, principal: Principal, label: str) -> dict[str, Any]:
        _operator(principal)
        _label(label)
        token = secrets.token_urlsafe(32)
        # The owner's id is the same on every route: the route is kept beside it.
        record = self._issue("enroll", {"principal": principal.id, "via": principal.name,
            "credential": principal.credential, "label": label,
            "token_hash": hashlib.sha256(token.encode()).hexdigest()}, 600)
        return {"id": record["id"], "token": token, "publicKey": self.registration_options(record)}

    def registration_options(self, record: dict) -> dict:
        return {
            "challenge": record["challenge"], "rp": {"id": self.rp_id, "name": "boxmunge"},
            "user": {"id": encode(hashlib.sha256(f"operator:{self.rp_id}".encode()).digest()),
                     "name": "operator", "displayName": "Operator"},
            "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in (-7, -8, -257)],
            "authenticatorSelection": {"userVerification": "required", "residentKey": "preferred"},
            "attestation": "none", "timeout": 120000}

    def login(self, host: str | None = None, *, nonce_hash: str, address: str = "unknown") -> dict[str, Any]:
        return self.logins.start(host, nonce_hash)

    def request_approval(self, principal: Principal, name: str, params: dict[str, Any], *, authorize=None, return_to=None) -> dict[str, Any]:
        action = self.registry.get(name)
        if principal.kind is not PrincipalKind.PLUGIN or (action.tier is not Tier.OPERATE and name not in (SECURITY_READS | WALL_OPERATIONS)):
            raise VerificationError("Only plugin operate calls may request an action approval.")
        violations = validate(approval_schema(action), params)
        if violations:
            raise VerificationError("Invalid action parameters; read the action catalog schema.")
        why = refusal(principal, action.tier) or param_tier_refusal(action, params, principal, frozenset(Tier))
        if why:
            raise VerificationError(why)
        grant = self.authorize_resource(principal, params)
        from boxmunge.api.plugin_permissions import enforce
        enforce(self.paths, grant, name, params)
        # Project-name and action checks may read project state. Authorize first.
        if isinstance(params.get("project"), str):
            try:
                validate_project_name(params["project"], paths=self.paths)
            except InvalidProjectName as exc:
                raise VerificationError(str(exc)) from exc
        problem = action.param_check(params) if action.param_check else None
        if problem:
            raise VerificationError(problem)
        problem = action.state_check(params, self.paths) if action.state_check else None
        if problem:
            raise VerificationError(problem)
        destination = {}
        if return_to is not None:
            destination = {"return_to": return_path(return_to), "return_host": grant.host}
        if action.risk_level(params, self.paths) is not Risk.HIGH:
            raise VerificationError("This action uses your login session. Send it through the UI without an approval.")
        if name not in (SECURITY_READS | WALL_OPERATIONS):
            require_plugin_plan(name)
        resolver = (lambda p, paths: security_plan(name, p)) if name in (SECURITY_READS | WALL_OPERATIONS) else action.resolve
        if resolver is None:
            raise VerificationError("Action has no pinned resolver; use its command over SSH.")
        if name in WALL_OPERATIONS:
            from boxmunge.api.wall_operations import canonical_params
            params = canonical_params(name, params, self.paths, grant)
        if name in SETTINGS_OPERATIONS:
            from boxmunge.api.settings_operations import canonical_params as settings_params
            params = settings_params(params, self.paths, create=True)
        record = self._issue("approve", {"principal": principal.id, "action": name,
            "params": params, "plan": None, **destination}, 120, before_issue=authorize)
        try:
            with nullcontext() if name in WALL_OPERATIONS else resolution_lock(params, self.paths):
                plan = resolver(params, self.paths)
            with exclusive_lock(self.lock):
                records = self._read()
                current = self._require(records, record["id"], "approve")
                current["payload"]["plan"] = plan
                current["binding"] = binding(current["payload"])
                self._write(records)
        except BaseException:
            with exclusive_lock(self.lock):
                records = self._read()
                records.pop(record["id"], None)
                self._write(records)
            raise
        return {"approval_id": record["id"],
                "approve_url": f"https://{self.rp_id}/approve/{record['id']}"}

    def pending(self, identifier: str, purpose: str) -> dict[str, Any]:
        if purpose == "login":
            return self.logins.pending(identifier)
        with exclusive_lock(self.lock):
            record = self._require(self._read(), identifier, purpose)
            return {key: value for key, value in record.items() if key not in ("binding",)}

    def _require(self, records, identifier: str, purpose: str) -> dict[str, Any]:
        record = records.get(identifier)
        if record is None or record["purpose"] != purpose or record["expires"] <= self.clock() or record["payload"].get("_rp_id") != self.rp_id:
            raise VerificationError("Challenge is unknown, expired or for another purpose; start again.")
        return record

    def complete(self, identifier: str, purpose: str, response: dict[str, Any], *, token: str = "") -> dict:
        if purpose == "login":
            return self.logins.complete(identifier, response)
        with exclusive_lock(self.lock):
            records = self._read()
            record = self._require(records, identifier, purpose)
            if purpose == "approve" and record["payload"].get("plan") is None:
                raise VerificationError("This approval plan is still being prepared. Wait for its link before confirming.")
            if record["used"]:
                raise VerificationError("Challenge was already used; start a new ceremony.")
            if purpose == "enroll" and (not isinstance(token, str) or not hmac.compare_digest(
                    hashlib.sha256(token.encode()).hexdigest(), record["payload"]["token_hash"])):
                raise VerificationError("Wrong enrollment token; run ui enroll over SSH again.")
            audit = AuditLog(self.paths.audit_log, create=False)
            action, metadata = f"ui.{purpose}", {"id": identifier}
            audit.append(audit_record("gate", action, "accepted", params=metadata))
            try:
                record["used"] = True
                self._write(records)  # single-use even when verification fails
                challenge = decode(record["challenge"], maximum=32)
                if purpose == "enroll":
                    key = registration(response, challenge, self.rp_id)
                    enroller = _enroller(record["payload"])
                    self.keys.add(enroller, key, record["payload"]["label"])
                    if enroller.name == SUPERVISOR_VIA:
                        access_approvers.allow(self.paths, key.credential_id)
                else:
                    key = self.keys.verify(response, challenge, self.rp_id)
                if purpose == "approve":
                    from boxmunge.api.ui_digest import record as record_digest
                    record_digest(self.paths, record)
                # The credential counter and nightly digest are durable BEFORE approval status.
                record["status"], record["credential"] = "approved", key.credential_id
                self._write(records)
            except BaseException:
                outcome(audit, self.paths, "gate", action, "failed", metadata)
                raise
            outcome(audit, self.paths, "gate", action, "succeeded", metadata)
            return {"id": identifier, "credential": key.credential_id, "status": "approved"}

    def states(self, principal, *, allows=lambda name, params: True):
        with exclusive_lock(self.lock):
            version = root_state.version(self.file)
            if version != self._states_version:
                # Cache admission inputs and the small state projection. The
                # full ceremony store is validated once for each file generation;
                # action parameters remain private and never enter the response.
                self._states_cache = tuple((record["payload"].get("principal"),
                    record["payload"]["action"], record["payload"]["params"], record["id"], record["expires"],
                    record["status"], record["used"]) for record in self._read().values()
                    if record["purpose"] == "approve")
                self._states_version = version
            now = self.clock()
            return [{"approval_id": identifier, "expires": expires,
                     "status": "expired" if expires <= now else
                         "approved" if status == "approved" else "failed" if used else "pending"}
                    for owner, name, params, identifier, expires, status, used in self._states_cache
                    if owner == principal.id and allows(name, params)]

    def approved(self, identifier: str, principal: Principal, name: str, params: dict[str, Any]) -> dict:
        if name in WALL_OPERATIONS:
            from boxmunge.api.wall_operations import canonical_params
            params = canonical_params(name, params, self.paths, self.authorize_resource(principal, params))
        if name in SETTINGS_OPERATIONS:
            from boxmunge.api.settings_operations import canonical_params as settings_params
            params = settings_params(params, self.paths)
        with exclusive_lock(self.lock):
            record = self._require(self._read(), identifier, "approve")
            payload = record["payload"]
            if (record["status"] != "approved" or not record["used"]
                    or payload["principal"] != principal.id or payload["action"] != name
                    or canonical(payload["params"]) != canonical(params)):
                raise VerificationError("Approval is not verified or belongs to another call; request a new approval.")
            with exclusive_lock(self.keys.lock):
                if not any(entry["credential_id"] == record["credential"] for entry in self.keys._read()):
                    raise VerificationError("Approval's passkey was removed; request a new approval with an active key.")
            grant = self.authorize_resource(principal, params)
            from boxmunge.api.plugin_permissions import enforce
            enforce(self.paths, grant, name, params)
            return record


def return_path(value):
    """The host comes from the Root registration, never from a browser URL."""
    from urllib.parse import unquote, urlsplit
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise VerificationError("return_to must be a path on this plugin's hostname.")
    try:
        decoded = unquote(value, errors="strict")
        parts = urlsplit(value)
    except (ValueError, UnicodeError) as exc:
        raise VerificationError("return_to must be a valid local path.") from exc
    if (not value.startswith("/") or value.startswith("//") or decoded.startswith("//")
            or parts.scheme or parts.netloc or any(c == "\\" or ord(c) <= 32 or ord(c) >= 127
                                                 for c in value + decoded)):
        raise VerificationError("return_to must be a local path without a hostname, backslash or whitespace.")
    return value
