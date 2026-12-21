# SPDX-License-Identifier: Apache-2.0
"""Stateless root-MACed passkey logins, separate from action approvals."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from boxmunge.api import root_state
from boxmunge.api.admission import canonical, parse
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.api.sessions import nonce_binding
from boxmunge.api.webauthn import ChallengeExpired, VerificationError, decode, encode
from boxmunge.state import StateError

LIFETIME = 120
DOMAIN = b"boxmunge-login-v1\0"


class Logins:
    def __init__(self, paths, rp_id, keys, clock):
        self.paths, self.rp_id, self.keys, self.clock = paths, rp_id, keys, clock
        self.key_file = root_state.path(paths, "ui-login-key.json")
        self.used_file = root_state.path(paths, "ui-login-used.json")
        self.lock = root_state.path(paths, "ui-login.lock")
        # Provision once at service construction, never per login.start. The
        # key stays in the existing root-only state tree; the gate cannot MAC.
        with root_state.lock(self.lock):
            text = root_state.read(self.key_file, limit=256)
            if text is None:
                text = canonical({"version": 1, "key": secrets.token_hex(32)})
                root_state.write(self.key_file, text)
            try:
                value = parse(text)
                if (not isinstance(value, dict) or set(value) != {"version", "key"}
                        or type(value["version"]) is not int or value["version"] != 1
                        or not isinstance(value["key"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["key"])):
                    raise ValueError("invalid login key")
                self.key = bytes.fromhex(value["key"])
            except (ValueError, TypeError, KeyError) as exc:
                raise StateError("Cannot read the private login key. Inspect config/ui-state over SSH.") from exc

    def start(self, host, nonce_hash):
        nonce_binding(nonce_hash)
        with root_state.lock(self.keys.lock):
            identifiers = [entry["credential_id"] for entry in self.keys._read()]
        if not identifiers:
            raise VerificationError("No passkey enrolled; the operator runs ui enroll over SSH.")
        payload = {"version": 1, "rp": self.rp_id, "host": host, "nonce_hash": nonce_hash,
                   "expires": int(self.clock()) + LIFETIME, "random": secrets.token_hex(32)}
        body = encode(canonical(payload).encode())
        token = body + "." + encode(hmac.digest(self.key, DOMAIN + body.encode(), "sha256"))
        return {"id": token, "publicKey": {"challenge": encode(hashlib.sha256(token.encode()).digest()),
            "rpId": self.rp_id, "allowCredentials": [{"type": "public-key", "id": key} for key in identifiers],
            "userVerification": "required", "timeout": LIFETIME * 1000}}

    def _require(self, token):
        try:
            if not isinstance(token, str) or not 1 <= len(token) <= 2048:
                raise ValueError("invalid token length")
            body, mac = token.split(".")
            signature = decode(mac, maximum=32)
            if encode(signature) != mac or not hmac.compare_digest(
                    hmac.digest(self.key, DOMAIN + body.encode(), "sha256"), signature):
                raise ValueError("invalid MAC")
            value = parse(decode(body, maximum=1024).decode())
            if (not isinstance(value, dict) or set(value) != {"version", "rp", "host", "nonce_hash", "expires", "random"}
                    or type(value["version"]) is not int or value["version"] != 1
                    or value["rp"] != self.rp_id
                    or value["host"] is not None and (not isinstance(value["host"], str) or len(value["host"]) > 253)
                    or type(value["expires"]) is not int or value["expires"] > self.clock() + LIFETIME
                    or not isinstance(value["random"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["random"])):
                raise ValueError("invalid payload, host or expiry")
            nonce_binding(value["nonce_hash"])
            if value["expires"] <= self.clock():
                raise ChallengeExpired("Login challenge expired; start again.")
            return value
        except ChallengeExpired:
            raise
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
            raise VerificationError("Login challenge is invalid, expired or for another purpose; start again.") from exc

    def _used(self):
        try:
            text = root_state.read(self.used_file, limit=4 * 1024 * 1024)
            if text is None:
                return {}
            value = parse(text)
            if (not isinstance(value, dict) or set(value) != {"version", "used"}
                    or type(value["version"]) is not int or value["version"] != 1
                    or not isinstance(value["used"], dict)
                    or any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key)
                           or type(expiry) is not int or expiry < 0 for key, expiry in value["used"].items())):
                raise ValueError("invalid used-login store")
            return {key: expiry for key, expiry in value["used"].items() if expiry > self.clock()}
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
            raise StateError("Cannot read used login challenges. Inspect config/ui-state over SSH.") from exc

    def pending(self, token):
        value = self._require(token)
        with root_state.lock(self.lock):
            used = hashlib.sha256(token.encode()).hexdigest() in self._used()
        return {"id": token, "purpose": "login", "challenge": encode(hashlib.sha256(token.encode()).digest()),
                "expires": value["expires"], "used": used, "status": "approved" if used else "pending",
                "payload": {"host": value["host"], "nonce_hash": value["nonce_hash"], "_rp_id": self.rp_id}}

    def complete(self, token, response):
        value = self._require(token)
        identifier = hashlib.sha256(token.encode()).hexdigest()
        with root_state.lock(self.lock):
            value = self._require(token)  # expiry still holds after any lock wait
            used = self._used()
            if identifier in used:
                raise VerificationError("Login challenge was already used; start a new login.")
            audit = AuditLog(self.paths.audit_log, create=False)
            metadata = {"id": identifier}
            audit.append(audit_record("gate", "ui.login", "accepted", params=metadata))
            try:
                key = self.keys.verify(response, hashlib.sha256(token.encode()).digest(), self.rp_id)
                # Invalid assertions never add entries. Counter persistence is
                # complete before the replay receipt, and receipt before code.
                used[identifier] = value["expires"]
                root_state.write(self.used_file, canonical({"version": 1, "used": used}) + "\n")
            except BaseException:
                outcome(audit, self.paths, "gate", "ui.login", "failed", metadata)
                raise
            outcome(audit, self.paths, "gate", "ui.login", "succeeded", metadata)
            return {"id": token, "credential": key.credential_id, "status": "approved"}
