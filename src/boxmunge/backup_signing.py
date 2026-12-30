# SPDX-License-Identifier: Apache-2.0
"""The signed statement a backup snapshot carries, and its sidecar.

A snapshot `<name>.tar.gz.age` is signed by the box's root-only Ed25519 key
(backup_signing_key) through the root signer (backup_sign_entry), with
OpenSSH's signature format (ssh_signing: `ssh-keygen -Y sign`) in the
namespace NAMESPACE. What is signed is the statement, canonical JSON:

    v          FORMAT_VERSION
    scope      "project:<name>", from the directory the file is in ("host"
               is reserved for host backups, which do not exist yet;
               "identity" is an off-box identity record, identity.offbox_seal)
    name       the snapshot's file name
    sha256     of the ciphertext, and its size in bytes
    box        the box ID: 128 random bits, no timestamp; nothing else
               identifies the box
    created    when it was taken (the signer's clock; for a snapshot adopted
               at an upgrade, the time in its name)
    adopted    whether it was signed at an upgrade rather than when taken
    signed_at  the signer's clock

The sidecar `<name>.tar.gz.age.sig` holds the exact statement text, the
signing key's text form and the SSH signature (base64). A verifier checks
the signature's structure here (the key inside it is the sidecar's, the
namespace is ours, nothing truncated or trailing), then the signature over
the exact statement bytes with ssh-keygen against that one trusted key, and
parses the statement only after. Anything unexpected (a field, a type, an
unknown version, a non-canonical form, a truncated signature, more than
MAX_SIDECAR bytes) is refused, naming the reason.

A key's text form is `bmsig-ed25519:<base64url of its 32 bytes>`; its
fingerprint is OpenSSH's (`ssh-keygen -l` prints the same).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from boxmunge import ssh_signing
from boxmunge.ssh_signing import Wire, ssh_string
from boxmunge.backup_signing_config import KEY_PREFIX, raw_public_key
from boxmunge.paths import InvalidProjectName, validate_storage_project_name

FORMAT_VERSION = 1
NAMESPACE = "boxmunge-backup-signature-v1"
MAX_SIDECAR = 4096
SIG_BYTES = 64
HOST_SCOPE = "host"
IDENTITY_SCOPE = "identity"
NEWER_RELEASE = "a newer boxmunge release reads it; upgrade this box first"
ED25519 = b"ssh-ed25519"

# 128 random bits in Crockford base32 (26 characters, as a ULID is written,
# but with no time in it).
BOX_ID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
UTC_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


class SignatureRefused(Exception):
    """A sidecar, statement or key that cannot be trusted. `reason` is a
    short code (bad-version, malformed, oversize, unknown-key, bad-signature)."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class PublicKey:
    raw: bytes   # the 32 bytes of the Ed25519 public key

    @property
    def text(self) -> str:
        return KEY_PREFIX + base64.urlsafe_b64encode(self.raw).decode("ascii").rstrip("=")

    @property
    def ssh_blob(self) -> bytes:
        return ssh_string(ED25519) + ssh_string(self.raw)

    @property
    def ssh_line(self) -> str:
        """As in an authorized_keys or allowed_signers line."""
        return "ssh-ed25519 " + base64.b64encode(self.ssh_blob).decode("ascii")

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256(self.ssh_blob).digest()
        return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def public_from_ssh_blob(blob: bytes) -> PublicKey:
    """The key an SSH public key blob holds. Raises SignatureRefused."""
    try:
        wire = Wire(blob)
        kind, raw = wire.string(), wire.string()
        wire.end()
    except ValueError:
        raise SignatureRefused("malformed", "the key is truncated") from None
    if kind != ED25519 or len(raw) != 32:
        raise SignatureRefused("malformed", "the key is not a 32-byte Ed25519 key")
    return PublicKey(raw)


def parse_key_text(text: str) -> PublicKey:
    """Raises SignatureRefused for anything but a canonical key text."""
    try:
        return PublicKey(raw_public_key(text))
    except ValueError as e:
        raise SignatureRefused("malformed", f"the key is not {e}") from None


@dataclass(frozen=True)
class Statement:
    v: int
    scope: str
    name: str
    sha256: str
    size: int
    box: str
    created: str
    adopted: bool
    signed_at: str


@dataclass(frozen=True)
class Sidecar:
    statement: str   # the exact signed text
    key: PublicKey   # the key the sidecar says signed it (and the signature holds)
    sig: str         # the SSH signature's base64 body


def _refuse_version(v: Any, what: str) -> None:
    if v != FORMAT_VERSION:
        shown = v if isinstance(v, int) and not isinstance(v, bool) else "not a number"
        raise SignatureRefused("bad-version", f"{what} has format version {shown}; this release "
                                              f"reads version {FORMAT_VERSION}: {NEWER_RELEASE}")


def new_box_id() -> str:
    """A new box ID: 16 random bytes, nothing else (no time, no host)."""
    n = int.from_bytes(secrets.token_bytes(16), "big")
    return "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(26)))


def time_limit(size: int) -> float:
    """Seconds the signer may spend hashing `size` bytes: 60 s and 30 s per
    GiB. Its client waits longer (signer_client)."""
    return 60 + 30 * size / 1024 ** 3


def project_scope(project: str) -> str:
    return f"project:{project}"


def _scope_ok(scope: Any) -> bool:
    if scope in (HOST_SCOPE, IDENTITY_SCOPE):
        return True
    if not isinstance(scope, str) or not scope.startswith("project:"):
        return False
    try:
        validate_storage_project_name(scope.removeprefix("project:"))
    except InvalidProjectName:
        return False
    return True


def canonical(stmt: Statement) -> str:
    """The statement's one text form: sorted keys, no whitespace, ASCII."""
    return json.dumps(asdict(stmt), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def parse_statement(text: str) -> Statement:
    """The statement `text` holds, refused unless every field is present,
    of its type and form, and `text` is exactly its canonical form."""
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        raise SignatureRefused("malformed", "the signed statement is not JSON") from None
    if not isinstance(doc, dict):
        raise SignatureRefused("malformed", "the signed statement is not a JSON object")
    _refuse_version(doc.get("v"), "the signed statement")
    names = {f.name for f in fields(Statement)}
    if set(doc) != names:
        raise SignatureRefused("malformed", "the signed statement's fields are not "
                                            f"exactly {', '.join(sorted(names))}")

    def form(name: str, pattern: re.Pattern[str]) -> bool:
        return isinstance(doc[name], str) and bool(pattern.fullmatch(doc[name]))
    checks = {
        "scope": _scope_ok(doc["scope"]), "name": form("name", _NAME),
        "sha256": form("sha256", _SHA256), "size": type(doc["size"]) is int and doc["size"] >= 0,
        "box": form("box", BOX_ID), "created": form("created", UTC_TIME),
        "adopted": type(doc["adopted"]) is bool, "signed_at": form("signed_at", UTC_TIME),
    }
    wrong = sorted(k for k, ok in checks.items() if not ok)
    if wrong:
        raise SignatureRefused("malformed", f"the signed statement's {', '.join(wrong)} "
                                            f"is not in the expected form")
    stmt = Statement(**doc)
    if canonical(stmt) != text:
        raise SignatureRefused("malformed", "the signed statement is not in canonical form")
    return stmt


def sign(key_path: Path, stmt: Statement) -> str:
    """The signature (base64) of the statement by the key at `key_path`.
    Raises ssh_signing.SshKeygenError."""
    return ssh_signing.sign(key_path, canonical(stmt).encode("ascii"), NAMESPACE)


def check_signature_blob(sig_b64: str, key: PublicKey) -> None:
    """The SSH signature is whole, in NAMESPACE, by `key`, an Ed25519
    signature of SIG_BYTES. Says nothing about whether it verifies."""
    try:
        blob = base64.b64decode(sig_b64, validate=True) if _B64.fullmatch(sig_b64) else b""
        wire = Wire(blob)
        if wire.take(6) != b"SSHSIG" or wire.uint32() != 1:
            raise SignatureRefused("malformed", "the signature is not an SSH signature, "
                                                "version 1")
        signer = public_from_ssh_blob(wire.string())
        context = (wire.string(), wire.string(), wire.string())
        inner = Wire(wire.string())
        wire.end()
        kind, sig = inner.string(), inner.string()
        inner.end()
    except (ValueError, binascii.Error):
        raise SignatureRefused("malformed", "the signature is truncated or not base64") from None
    if signer != key:
        raise SignatureRefused("malformed", "the signature holds another key than the one "
                                            "the signature file names")
    if context != (NAMESPACE.encode(), b"", b"sha512"):
        raise SignatureRefused("malformed", "the signature is not a boxmunge backup signature")
    if kind != ED25519 or len(sig) != SIG_BYTES:
        raise SignatureRefused("malformed", "the signature is truncated or not Ed25519")


def encode_sidecar(stmt_text: str, key: PublicKey, sig_b64: str) -> bytes:
    doc = {"v": FORMAT_VERSION, "statement": stmt_text, "key": key.text, "sig": sig_b64}
    raw = (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
           + "\n").encode("ascii")
    if len(raw) > MAX_SIDECAR:
        raise ValueError(f"a sidecar of {len(raw)} bytes is over the {MAX_SIDECAR}-byte limit")
    return raw


def parse_sidecar(raw: bytes) -> Sidecar:
    """The sidecar's parts, refused past MAX_SIDECAR bytes before any parse,
    for anything but ASCII, unknown fields or version, a key that is not a
    key and a signature that is not whole. Not yet verified."""
    if len(raw) > MAX_SIDECAR:
        raise SignatureRefused("oversize", f"the signature file is over {MAX_SIDECAR} bytes")
    if not raw.isascii():
        raise SignatureRefused("malformed", "the signature file is not ASCII")
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, RecursionError):
        raise SignatureRefused("malformed", "the signature file is not JSON") from None
    if not isinstance(doc, dict):
        raise SignatureRefused("malformed", "the signature file is not a JSON object")
    _refuse_version(doc.get("v"), "the signature file")
    if set(doc) != {"v", "statement", "key", "sig"} or not all(
            isinstance(doc[k], str) and doc[k].isascii() for k in ("statement", "key", "sig")):
        raise SignatureRefused("malformed", "the signature file's fields are not exactly "
                                            "v, statement, key and sig")
    key = parse_key_text(doc["key"])
    check_signature_blob(doc["sig"], key)
    return Sidecar(statement=doc["statement"], key=key, sig=doc["sig"])


def verify(sidecar: Sidecar, trusted: Mapping[str, PublicKey]) -> Statement:
    """The statement, once ssh-keygen finds the signature over its exact
    bytes valid for the trusted key the sidecar names. `trusted` is keyed by
    key text. Raises SignatureRefused (unknown-key, bad-signature, malformed,
    bad-version) or ssh_signing.SshKeygenError. The caller still compares
    the statement with the file."""
    pub = trusted.get(sidecar.key.text)
    if pub is None:
        raise SignatureRefused("unknown-key", "signed by a key this box does not trust "
                                              f"({sidecar.key.fingerprint})")
    if not ssh_signing.verify(pub.ssh_line, sidecar.sig, sidecar.statement.encode("ascii"),
                              NAMESPACE):
        raise SignatureRefused("bad-signature", "the signature does not match the "
                                                "statement: altered or forged")
    return parse_statement(sidecar.statement)
