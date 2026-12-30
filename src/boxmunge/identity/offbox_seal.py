# SPDX-License-Identifier: Apache-2.0
"""Signed off-box identity records: the box's backup signing key, as project backups use it.

Every `.json` object under `<backup_remote>/_identity/` (a snapshot's or a
journal copy's record, `latest.jsonl.json`, `head.json`) is an envelope:

    {"v": 1, "body": <text>, "sidecar": <text>}

`body` is canonical JSON `{"rel", "record", "payload"}`: the object's own
path under `_identity/`, the record, and the sha256 and size of the `.age`
payload beside it as uploaded (null for a head). `sidecar` is a project
backup's sidecar (backup_signing.encode_sidecar): a statement in scope
"identity" naming the object's file name and the body's sha256 and size, signed
by the box's root-only Ed25519 key (backup_signing_key) with ssh-keygen in
the backup-signature namespace. Scope "identity" keeps it from ever passing as a
project snapshot's sidecar, and a project sidecar from ever passing as this.

Unsealing one checks the envelope's shape, the signature over the exact
statement, that the statement names this object and this body, and that the
body names this path. A record signed by a key this box doesn't trust (a
rebuilt box whose signing key wasn't restored, or a different one) opens
with `trusted=False` once its own signature checks out: the caller says so
plainly and asks the owner before using it. Anything else is refused.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from boxmunge import backup_signing as bs
from boxmunge.backup_signing_key import ROTATE, SigningKeyProblem, load_signer, trusted_keys, utc_text
from boxmunge.config import ConfigError
from boxmunge.ssh_signing import SshKeygenError

ENVELOPE_VERSION = 1
ENVELOPE_LIMIT = 256 * 1024


class SealRefused(Exception):
    """An off-box record that can't be trusted, or one that can't be signed: (message with the fix)."""


@dataclass(frozen=True)
class Opened:
    record: dict
    payload: dict | None        # {"sha256", "bytes"} of the `.age` object beside it
    signer: str                 # the signing key's fingerprint
    box: str                    # the box ID in the signed statement
    trusted: bool               # signed by a key this box trusts


def _canonical(doc: object) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _basename(rel: str) -> str:
    return rel.rpartition("/")[2]


class Sealer:
    def __init__(self, paths):
        self.paths = paths
        self._trusted: dict[str, bs.PublicKey] | None = None

    def seal(self, rel: str, record: dict, payload: dict | None) -> bytes:
        body = _canonical({"rel": rel, "record": record, "payload": payload})
        try:
            key, public = load_signer(self.paths)
            now = utc_text()
            stmt = bs.Statement(v=bs.FORMAT_VERSION, scope=bs.IDENTITY_SCOPE, name=_basename(rel),
                                sha256=hashlib.sha256(body.encode()).hexdigest(), size=len(body.encode()),
                                box=public.box, created=now, adopted=False, signed_at=now)
            sidecar = bs.encode_sidecar(bs.canonical(stmt), key, bs.sign(self.paths.backup_signing_key, stmt))
        except (SigningKeyProblem, SshKeygenError, ValueError) as exc:
            raise SealRefused(f"The off-box identity record {rel} could not be signed with the backup signing "
                              f"key: {exc}") from exc
        return (_canonical({"v": ENVELOPE_VERSION, "body": body, "sidecar": sidecar.decode("ascii")}) + "\n").encode()

    def _trusted_keys(self) -> dict[str, bs.PublicKey]:
        if self._trusted is None:
            try:
                self._trusted = trusted_keys(self.paths, [])
            except FileNotFoundError:
                raise SealRefused(f"This box has no backup signing record ({self.paths.backup_signing_record}), "
                                  f"so no off-box identity record can be checked. Start one: {ROTATE}") from None
            except (SigningKeyProblem, ConfigError, bs.SignatureRefused) as exc:
                raise SealRefused(f"The keys this box trusts for backups can't be read: {exc}") from exc
        return self._trusted

    def unseal(self, raw: bytes, rel: str) -> Opened:
        """The record in the envelope `raw`, fetched from `rel`; SealRefused unless it checks out."""
        def refuse(why: str) -> SealRefused:
            return SealRefused(f"The off-box identity record {rel} {why}, so it is not used. Nothing signed "
                               f"by this box's backup key was there: it was written by something else or "
                               f"damaged. Find out what changed it; the box's own copies are kept.")
        if len(raw) > ENVELOPE_LIMIT:
            raise refuse(f"is larger than {ENVELOPE_LIMIT} bytes")
        try:
            doc = json.loads(raw.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise refuse("is not a signed record (not ASCII JSON)") from None
        if not isinstance(doc, dict) or set(doc) != {"v", "body", "sidecar"} or doc["v"] != ENVELOPE_VERSION \
                or not isinstance(doc["body"], str) or not isinstance(doc["sidecar"], str):
            raise refuse("is unsigned, or not a signed record this release reads")
        try:
            sidecar = bs.parse_sidecar(doc["sidecar"].encode("ascii"))
            trusted = self._trusted_keys()
            known = sidecar.key.text in trusted
            stmt = bs.verify(sidecar, trusted if known else {sidecar.key.text: sidecar.key})
        except (bs.SignatureRefused, UnicodeEncodeError) as exc:
            raise refuse(f"has a signature that doesn't check out ({exc})") from exc
        except SshKeygenError as exc:
            raise SealRefused(f"The off-box identity record {rel} could not be checked: {exc}") from exc
        body = doc["body"].encode("ascii", errors="replace")
        if stmt.scope != bs.IDENTITY_SCOPE or stmt.name != _basename(rel) \
                or (stmt.sha256, stmt.size) != (hashlib.sha256(body).hexdigest(), len(body)):
            raise refuse("is signed for another object")
        parsed = json.loads(body)
        if not isinstance(parsed, dict) or set(parsed) != {"rel", "record", "payload"} or parsed["rel"] != rel \
                or not isinstance(parsed["record"], dict) or not _payload_ok(parsed["payload"]):
            raise refuse("is signed for another object")
        return Opened(parsed["record"], parsed["payload"], sidecar.key.fingerprint, stmt.box, known)


def _payload_ok(payload: object) -> bool:
    return payload is None or (isinstance(payload, dict) and set(payload) == {"sha256", "bytes"}
                               and isinstance(payload["sha256"], str) and len(payload["sha256"]) == 64
                               and type(payload["bytes"]) is int and payload["bytes"] >= 0)


def fingerprint_prefix(fingerprint: str) -> str:
    """What the owner types to accept a key: the first 8 characters after `SHA256:`."""
    return fingerprint.removeprefix("SHA256:")[:8]


def untrusted_notice(signers: set[tuple[str, str]]) -> str:
    """The plain statement before the owner is asked to accept records signed by unknown keys."""
    named = "; ".join(f"key {fp} (box {box})" for fp, box in sorted(signers))
    return (f"The off-box identity records are signed by {named}, which this box doesn't trust: its backup "
            f"signing key wasn't restored with this box, or is a different one. Their signatures check out, "
            f"so they weren't changed after signing, but nothing shows that key is your previous box's. "
            f"Compare the fingerprint with your recovery notes, or put back the previous box's key "
            f"(config/signing/) and record first.")
