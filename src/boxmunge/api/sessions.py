# SPDX-License-Identifier: Apache-2.0
"""Apid owns browser sessions; gate and apid share only the proof MAC key.

Session cookies and exchange codes are random bearer secrets. Only their hashes
are stored. Plugin proofs expire within sixty seconds, are plugin-bound and
single use across daemon instances. Consuming one never refreshes session idle
time: only a new authenticated browser request through the gate does that.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import re
import time
from typing import Callable

from boxmunge.api.admission import canonical, parse
from boxmunge.api.webauthn import VerificationError, decode, encode
from boxmunge.api import root_state
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

IDLE = 12 * 60 * 60
ABSOLUTE = 7 * 24 * 60 * 60
PROOF_LIFETIME = 60
TOUCH_INTERVAL = 60  # idle expiry is 12 h; minute-grain last-seen loses nothing
MAX_SESSIONS = 128
MAX_PROOFS = 4096


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def nonce_binding(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise VerificationError("A browser login binding is required. Open the dashboard and sign in again.")
    return value


def make_proof(key: bytes, session: str, plugin: str, *, now: int | None = None) -> str:
    if len(key) != 32:
        raise ValueError("Session proof key must contain 32 bytes.")
    payload = {"session": digest(session), "plugin": plugin,
               "expires": int(time.time() if now is None else now) + PROOF_LIFETIME,
               "nonce": secrets.token_hex(16)}
    body = encode(canonical(payload).encode())
    return body + "." + encode(hmac.digest(key, body.encode(), "sha256"))


class Sessions:
    def __init__(self, paths: BoxPaths, key: bytes, *,
                 credential_active: Callable[[str], bool],
                 clock: Callable[[], float] = time.time) -> None:
        if len(key) != 32:
            raise ValueError("Session proof key must contain 32 bytes.")
        self.file, self.lock = root_state.path(paths, "ui-sessions.json"), root_state.path(paths, "ui-sessions.lock")
        self.key, self.clock, self.credential_active = key, clock, credential_active

    def _read(self) -> dict:
        try:
            raw = root_state.read(self.file, limit=2 * 1024 * 1024)
            doc = parse(raw) if raw is not None else {"version": 1, "sessions": {}, "codes": {}, "nonces": {}}
            if (not isinstance(doc, dict) or set(doc) != {"version", "sessions", "codes", "nonces"}
                    or type(doc["version"]) is not int or doc["version"] != 1
                    or any(not isinstance(doc[k], dict) for k in ("sessions", "codes", "nonces"))
                    or len(doc["sessions"]) > MAX_SESSIONS or len(doc["nonces"]) > MAX_PROOFS
                    or len(doc["codes"]) > MAX_SESSIONS):
                raise ValueError("invalid session store")
            now = self.clock()
            for sid, record in doc["sessions"].items():
                if (not isinstance(sid, str) or len(sid) != 64 or not isinstance(record, dict)
                        or set(record) != {"credential", "host", "created", "seen"}
                        or not isinstance(record["credential"], str) or not isinstance(record["host"], str)
                        or type(record["created"]) is not int or type(record["seen"]) is not int
                        or not 0 <= record["created"] <= record["seen"] <= now):
                    raise ValueError("invalid browser session record or time")
            for identifier, code in list(doc["codes"].items()):
                if isinstance(code, dict) and set(code) == {"credential", "host", "expires"}:
                    del doc["codes"][identifier]
                    continue

                if (not isinstance(code, dict) or set(code) != {"credential", "host", "expires", "nonce_hash"}
                        or not isinstance(code["credential"], str) or not isinstance(code["host"], str)
                        or type(code["expires"]) is not int or not 0 <= code["expires"] <= now + 60):
                    raise ValueError("invalid login code record")
                nonce_binding(code["nonce_hash"])
            if any(type(expiry) is not int or not 0 <= expiry <= now + PROOF_LIFETIME
                   for expiry in doc["nonces"].values()):
                raise ValueError("invalid session proof record")
            return doc
        except (ValueError, TypeError, OSError, RecursionError) as exc:
            raise StateError(f"Cannot read {self.file}: {exc}. Inspect session state and sign in again.") from exc

    def _write(self, doc: dict) -> None:
        root_state.write(self.file, canonical(doc) + "\n")

    def _active(self, doc: dict, sid: str) -> dict:
        record = doc["sessions"].get(sid)
        now = self.clock()
        if (not record or now >= record["created"] + ABSOLUTE or now >= record["seen"] + IDLE
                or not self.credential_active(record["credential"])):
            raise VerificationError("Your session ended or its passkey was removed. Sign in again.")
        return record

    def _prune(self, doc: dict) -> None:
        now = self.clock()
        doc["sessions"] = {k: v for k, v in doc["sessions"].items()
                           if now < v["created"] + ABSOLUTE and now < v["seen"] + IDLE}
        doc["codes"] = {k: v for k, v in doc["codes"].items() if now < v["expires"]}
        doc["nonces"] = {k: v for k, v in doc["nonces"].items() if now < v}

    def issue_code(self, credential: str, host: str, nonce_hash: str) -> str:
        nonce_binding(nonce_hash)
        if not self.credential_active(credential):
            raise VerificationError("Passkey was removed. Enroll a passkey over SSH.")
        with exclusive_lock(self.lock):
            doc = self._read()
            self._prune(doc)
            if len(doc["sessions"]) >= MAX_SESSIONS or len(doc["codes"]) >= MAX_SESSIONS:
                raise VerificationError("Too many browser sessions. Sign out an unused browser and retry.")
            code = secrets.token_urlsafe(32)
            doc["codes"][digest(code)] = {"credential": credential, "host": host,
                                          "expires": int(self.clock()) + 60, "nonce_hash": nonce_hash}
            self._write(doc)
            return code

    def exchange(self, code: str, host: str, nonce_hash: str) -> str:
        nonce_binding(nonce_hash)
        with exclusive_lock(self.lock):
            doc = self._read()
            record = doc["codes"].get(digest(code))
            if (not record or record["host"] != host or not hmac.compare_digest(record["nonce_hash"], nonce_hash)
                    or self.clock() >= record["expires"]
                    or not self.credential_active(record["credential"])):
                raise VerificationError("Login code is invalid or expired. Sign in again.")
            del doc["codes"][digest(code)]
            self._prune(doc)
            if len(doc["sessions"]) >= MAX_SESSIONS:
                raise VerificationError("Too many browser sessions. Sign out an unused browser and retry.")
            session = secrets.token_urlsafe(32)
            now = int(self.clock())
            doc["sessions"][digest(session)] = {"credential": record["credential"],
                                                "host": host, "created": now, "seen": now}
            self._write(doc)
            return session

    def _checked(self, session: str, host: str) -> tuple[dict, dict]:
        doc = self._read()
        record = self._active(doc, digest(session))
        if record["host"] != host:
            raise VerificationError("Session belongs to another UI host. Sign in here.")
        return doc, record

    def touch(self, session: str, host: str) -> dict:
        """Validate on every call; refresh `seen` at most once per TOUCH_INTERVAL.

        The unlocked read is safe: the store is replaced atomically, so a read
        sees a whole document. Validity is re-derived from it on every call;
        only the bookkeeping write is throttled, and re-checked under the lock."""
        _, record = self._checked(session, host)
        if int(self.clock()) - record["seen"] >= TOUCH_INTERVAL:
            with exclusive_lock(self.lock):
                doc, record = self._checked(session, host)
                now = int(self.clock())
                if now - record["seen"] >= TOUCH_INTERVAL:
                    record["seen"] = now
                    self._write(doc)
        return {"session": digest(session), "credential": record["credential"]}

    def revoke(self, session: str) -> None:
        with exclusive_lock(self.lock):
            doc = self._read()
            doc["sessions"].pop(digest(session), None)
            self._write(doc)

    def listing(self, principal):
        from boxmunge.api.passkeys import _operator
        _operator(principal)
        with exclusive_lock(self.lock):
            doc = self._read()
            self._prune(doc)
            return [{"id": identifier, **record} for identifier, record in doc["sessions"].items()]

    def revoke_id(self, principal, identifier):
        from boxmunge.api.passkeys import _operator
        _operator(principal)
        return self.end(identifier)

    def end(self, identifier):
        """Internal mutation after SSH or signed high-risk job authorization."""
        if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{64}", identifier):
            raise VerificationError("Use one session id from ui sessions list.")
        with exclusive_lock(self.lock):
            doc = self._read()
            if identifier not in doc["sessions"]:
                raise VerificationError("Unknown session. Inspect ui sessions list.")
            del doc["sessions"][identifier]
            self._write(doc)

    def end_host(self, host: str) -> int:
        """End every browser session and pending login code for `host` (a
        plugin UI host being removed): once the host is free no other site
        may collect them, and a reinstall at that host must not revive them.
        Returns how many sessions ended."""
        with exclusive_lock(self.lock):
            doc = self._read()
            ended = [sid for sid, record in doc["sessions"].items() if record["host"] == host]
            for sid in ended:
                del doc["sessions"][sid]
            doc["codes"] = {k: v for k, v in doc["codes"].items() if v["host"] != host}
            self._write(doc)
            return len(ended)

    def active_id(self, sid: str, *, host=None) -> None:
        with exclusive_lock(self.lock):
            record = self._active(self._read(), sid)
            if host is not None and record["host"] != host:
                raise VerificationError("Session belongs to another UI host. Sign in here.")

    def consume(self, proof: str, plugin: str, *, host=None) -> dict:
        try:
            if not isinstance(proof, str) or len(proof) > 1024:
                raise ValueError("missing proof")
            body, mac = proof.split(".")
            if not hmac.compare_digest(hmac.digest(self.key, body.encode(), "sha256"), decode(mac, maximum=32)):
                raise ValueError("invalid MAC")
            value = parse(decode(body, maximum=512).decode())
            now = self.clock()
            if (set(value) != {"session", "plugin", "expires", "nonce"}
                    or value["plugin"] != plugin or type(value["expires"]) is not int
                    or not now < value["expires"] <= now + PROOF_LIFETIME
                    or not isinstance(value["nonce"], str) or len(value["nonce"]) != 32):
                raise ValueError("wrong plugin, expiry or nonce")
            with exclusive_lock(self.lock):
                doc = self._read()
                self._prune(doc)
                record = self._active(doc, value["session"])
                if host is not None and record["host"] != host:
                    raise ValueError("session belongs to another UI host")
                nonce = digest(proof)
                if nonce in doc["nonces"] or len(doc["nonces"]) >= MAX_PROOFS:
                    raise ValueError("proof already used or proof capacity reached")
                doc["nonces"][nonce] = value["expires"]
                self._write(doc)
            return {"session": value["session"]}
        except (ValueError, TypeError, KeyError, UnicodeError) as exc:
            raise VerificationError("A fresh proof from the gate is required. Reload the UI and retry.") from exc


    def info(self, sid, *, host):
        with exclusive_lock(self.lock):
            record = self._active(self._read(), sid)
            if record["host"] != host:
                raise VerificationError("Session belongs to another plugin hostname.")
            return {"id": sid, "host": host, "created": record["created"], "last_used": record["seen"],
                    "expires": min(record["created"] + ABSOLUTE, record["seen"] + IDLE)}
