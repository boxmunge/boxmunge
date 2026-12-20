# SPDX-License-Identifier: Apache-2.0
"""Apid's locked, atomic passkey store; the gate never reads or writes it."""
from __future__ import annotations

from dataclasses import asdict, replace
from datetime import datetime, timezone
from typing import Any

from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.principal import Principal, PrincipalKind
from boxmunge.api.webauthn import RegisteredKey, VerificationError, assertion, decode
from boxmunge.api import root_state
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

MAX_KEYS = 32
_FIELDS = {"credential_id", "algorithm", "public_key", "counter", "aaguid", "label", "created", "last_used"}


class PasskeyFailed(VerificationError):
    """A live assertion reached credential verification and failed."""

    def __init__(self, message, reason="other"):
        super().__init__(message)
        self.reason = reason


class PasskeyStore:
    def listing_for_gate(self) -> list[dict]:
        """Credential ids only. The gate never receives public keys or counters."""
        with exclusive_lock(self.lock):
            return [{"credential_id": key["credential_id"]} for key in self._read()]

    def __init__(self, paths: BoxPaths) -> None:
        self.paths = paths
        self.file = root_state.path(paths, "passkeys.json")
        self.lock = root_state.path(paths, "passkeys.lock")

    def _read(self) -> list[dict[str, Any]]:
        try:
            raw = root_state.read(self.file, limit=128 * 1024)
            if raw is None:
                return []
            doc = parse(raw)
            if (not isinstance(doc, dict) or set(doc) != {"version", "credentials"}
                    or type(doc["version"]) is not int or doc["version"] != 1
                    or not isinstance(doc["credentials"], list) or len(doc["credentials"]) > MAX_KEYS):
                raise ValueError("invalid passkey store version/shape")
            seen = set()
            for entry in doc["credentials"]:
                if not isinstance(entry, dict) or set(entry) != _FIELDS:
                    raise ValueError("invalid credential fields")
                key = _key(entry)
                decode(key.credential_id, maximum=1024)
                if key.credential_id in seen or key.algorithm not in (-7, -8, -257):
                    raise ValueError("duplicate credential or unsupported algorithm")
                if type(key.counter) is not int or not 0 <= key.counter <= 0xffffffff:
                    raise ValueError("invalid credential counter")
                _label(entry["label"])
                if not isinstance(entry["public_key"], str) or len(entry["public_key"]) > 8192:
                    raise ValueError("invalid credential public key")
                seen.add(key.credential_id)
            return doc["credentials"]
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
            raise StateError(f"Cannot read {self.file}: {exc}. Inspect its ownership and "
                             "restore the trusted passkey store; do not enroll through a broken store.") from exc

    def _write(self, entries: list[dict[str, Any]]) -> None:
        root_state.write(self.file, canonical({"version": 1, "credentials": entries}) + "\n")

    def listing(self, principal: Principal) -> list[dict[str, Any]]:
        _operator(principal)
        with exclusive_lock(self.lock):
            return [{key: entry[key] for key in ("credential_id", "label", "created", "last_used")}
                    for entry in self._read()]

    def add(self, principal: Principal, key: RegisteredKey, label: str) -> None:
        _operator(principal)
        _label(label)
        with exclusive_lock(self.lock):
            entries = self._read()
            if any(entry["credential_id"] == key.credential_id for entry in entries):
                raise VerificationError("This passkey is already enrolled; use ui passkeys list.")
            if len(entries) >= MAX_KEYS:
                raise VerificationError("32 passkeys are enrolled; remove an unused passkey over SSH.")
            now = _now()
            params = {"credential_id": key.credential_id, "label": label}
            audit = AuditLog(self.paths.audit_log, create=False)
            audit.append(audit_record(principal.id, "ui.enroll", "accepted", params=params))
            try:
                self._write([*entries, {**asdict(key), "label": label, "created": now, "last_used": None}])
            except BaseException:
                outcome(audit, self.paths, principal.id, "ui.enroll", "failed", params)
                raise
            outcome(audit, self.paths, principal.id, "ui.enroll", "succeeded", params)
        # Enrollment is operator-only, and always sends an informational
        # alert. Import here to keep verification independent of network
        # notification plumbing.
        from boxmunge.notify import notify
        added = datetime.fromisoformat(now.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
        notify(self.paths, "boxmunge: passkey enrolled",
               f"Passkey '{label}' was added at {added}. If you did not add it, remove it from the "
               "deploy shell: run ui passkeys list, then ui passkeys remove ID.",
               component="ui", priority=0)

    def remove(self, principal: Principal, credential_id: str) -> None:
        _operator(principal)
        with exclusive_lock(self.lock):
            entries = self._read()
            kept = [entry for entry in entries if entry["credential_id"] != credential_id]
            if len(kept) == len(entries):
                raise VerificationError("Unknown passkey; use ui passkeys list to find its id.")
            params = {"credential_id": credential_id}
            audit = AuditLog(self.paths.audit_log, create=False)
            audit.append(audit_record(principal.id, "ui.passkeys_remove", "accepted", params=params))
            try:
                self._write(kept)
            except BaseException:
                outcome(audit, self.paths, principal.id, "ui.passkeys_remove", "failed", params)
                raise
            outcome(audit, self.paths, principal.id, "ui.passkeys_remove", "succeeded", params)

    def verify(self, response: dict[str, Any], challenge: bytes, rp_id: str) -> RegisteredKey:
        """Verify and durably advance counter BEFORE returning success to an approval.

        Caller must hold and redeem its purpose-bound challenge independently.
        A failed counter write never yields an approved assertion.
        """
        credential_id = response.get("rawId")
        with exclusive_lock(self.lock):
            entries = self._read()
            for index, entry in enumerate(entries):
                if entry["credential_id"] != credential_id:
                    continue
                key = _key(entry)
                try:
                    counter = assertion(response, challenge, rp_id, key)
                except VerificationError as exc:
                    raise PasskeyFailed(str(exc), exc.reason) from exc
                advanced = replace(key, counter=counter)
                entries[index] = {**entry, "counter": counter, "last_used": _now()}
                self._write(entries)
                return advanced
        raise PasskeyFailed("Unknown credential; enroll this passkey over SSH.", "unknown_credential")


def _key(entry: dict[str, Any]) -> RegisteredKey:
    return RegisteredKey(**{name: entry[name] for name in
        ("credential_id", "algorithm", "public_key", "counter", "aaguid")})


def _operator(principal: Principal) -> None:
    if principal.kind is not PrincipalKind.OPERATOR:
        raise VerificationError("Passkeys are managed only by the operator over SSH.")


def _label(label: str) -> None:
    if (not isinstance(label, str) or not 1 <= len(label) <= 64 or label != label.strip()
            or any(ord(char) < 32 or ord(char) > 126 for char in label)):
        raise VerificationError("Passkey label must be 1–64 printable ASCII characters; give a short device name.")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
