# SPDX-License-Identifier: Apache-2.0
"""Bounded WebAuthn verification using only cryptography.

The version-check service uses the same ceremony rules but depends on
Flask/webauthn and a single-credential SQLite schema. Server verification
cannot import that application. Browser base64url serialization is shared
in shape; public keys are derived here from COSE, never trusted from gate.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from boxmunge.api.admission import parse

ALGORITHMS = frozenset({-7, -8, -257})
_B64 = re.compile(r"[A-Za-z0-9_-]+")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


EXPIRED_CHALLENGE, BAD_SIGNATURE, UNKNOWN_CREDENTIAL = "expired_challenge", "bad_signature", "unknown_credential"
WRONG_ORIGIN, CLAIM_OFF, OTHER = "wrong_origin", "claim_off", "other"
REASONS = frozenset({EXPIRED_CHALLENGE, BAD_SIGNATURE, UNKNOWN_CREDENTIAL, WRONG_ORIGIN, CLAIM_OFF, OTHER})


class VerificationError(ValueError):
    """A failed passkey ceremony; start a new challenge before retrying.

    `reason` is the fixed audit code for the failure, chosen by exception
    type alone, never from credential data or user input."""
    reason = OTHER


class ChallengeExpired(VerificationError):
    reason = EXPIRED_CHALLENGE


class BadSignature(VerificationError):
    reason = BAD_SIGNATURE


class UnknownCredential(VerificationError):
    reason = UNKNOWN_CREDENTIAL


class WrongOrigin(VerificationError):
    reason = WRONG_ORIGIN


class ClaimOff(VerificationError):
    reason = CLAIM_OFF


def encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def decode(value: Any, *, maximum: int = 8192) -> bytes:
    if not isinstance(value, str) or not _B64.fullmatch(value) or len(value) > maximum * 2:
        raise VerificationError("Expected bounded unpadded base64url; start a new ceremony.")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except ValueError as exc:
        raise VerificationError("Malformed base64url; start a new ceremony.") from exc
    if not raw or len(raw) > maximum or encode(raw) != value:
        raise VerificationError("Noncanonical or oversized base64url; start a new ceremony.")
    return raw


class _Cbor:
    """Only bounded integer-keyed COSE maps, integers and byte strings."""
    def __init__(self, data: bytes) -> None:
        if len(data) > 2048:
            raise VerificationError("COSE key exceeds 2048 bytes.")
        self.data, self.offset = data, 0

    def take(self, length: int) -> bytes:
        if self.offset + length > len(self.data):
            raise VerificationError("Truncated COSE key.")
        value = self.data[self.offset:self.offset + length]
        self.offset += length
        return value

    def value(self, depth: int = 0):
        head = self.take(1)[0]
        major, extra = head >> 5, head & 31
        if extra < 24:
            size = extra
        elif extra in (24, 25, 26):
            width = {24: 1, 25: 2, 26: 4}[extra]
            size = int.from_bytes(self.take(width), "big")
            if size < {24: 24, 25: 256, 26: 65536}[extra]:
                raise VerificationError("Noncanonical COSE integer/length.")
        else:
            raise VerificationError("Indefinite or oversized COSE value.")
        if major in (0, 1):
            return size if major == 0 else -1 - size
        if major == 2 and size <= 512:
            return self.take(size)
        if major == 5 and depth == 0 and 1 <= size <= 6:
            result = {}
            for _ in range(size):
                key = self.value(depth + 1)
                if type(key) is not int or key in result:
                    raise VerificationError("COSE map needs unique integer keys.")
                result[key] = self.value(depth + 1)
            return result
        raise VerificationError("Unsupported COSE type or length.")


def cose_spki(data: bytes) -> tuple[int, str, int]:
    """(algorithm, SPKI PEM, bytes consumed), allowing following auth extensions."""
    parser = _Cbor(data)
    key = parser.value()
    if not isinstance(key, dict) or key.get(3) not in ALGORITHMS:
        raise VerificationError("Only ES256, Ed25519 and RS256 credentials are supported.")
    algorithm = key[3]
    try:
        if algorithm == -7:
            if set(key) != {1, 3, -1, -2, -3} or key[1] != 2 or key[-1] != 1:
                raise ValueError("ES256 key type or curve")
            if not all(isinstance(key[k], bytes) and len(key[k]) == 32 for k in (-2, -3)):
                raise ValueError("P-256 coordinate size")
            public = ec.EllipticCurvePublicNumbers(int.from_bytes(key[-2], "big"),
                int.from_bytes(key[-3], "big"), ec.SECP256R1()).public_key()
        elif algorithm == -8:
            if set(key) != {1, 3, -1, -2} or key[1] != 1 or key[-1] != 6:
                raise ValueError("Ed25519 key type or curve")
            if not isinstance(key[-2], bytes) or len(key[-2]) != 32:
                raise ValueError("Ed25519 key size")
            public = ed25519.Ed25519PublicKey.from_public_bytes(key[-2])
        else:
            if set(key) != {1, 3, -1, -2} or key[1] != 3:
                raise ValueError("RSA key type")
            if not all(isinstance(key[k], bytes) and key[k] and key[k][0] for k in (-1, -2)):
                raise ValueError("RSA unsigned integer encoding")
            modulus, exponent = int.from_bytes(key[-1], "big"), int.from_bytes(key[-2], "big")
            if not 2048 <= modulus.bit_length() <= 4096 or exponent < 65537 or exponent % 2 == 0:
                raise ValueError("RSA modulus/exponent limits")
            public = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except (ValueError, TypeError, KeyError) as exc:
        raise VerificationError(f"Invalid COSE public key ({exc}); enroll again.") from exc
    pem = public.public_bytes(serialization.Encoding.PEM,
                              serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return algorithm, pem, parser.offset


def _client(encoded: str, challenge: bytes, rp_id: str, purpose: str) -> bytes:
    if (not _HOST.fullmatch(rp_id) or ".." in rp_id or "." not in rp_id
            or any(not part or len(part) > 63 or part.startswith("-") or part.endswith("-") for part in rp_id.split("."))):
        raise VerificationError("RP ID must be the configured gate hostname.")
    raw = decode(encoded)
    try:
        doc = parse(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise VerificationError("Invalid clientDataJSON; start a new ceremony.") from exc
    if (not isinstance(doc, dict) or doc.get("type") != purpose
            or doc.get("origin") != f"https://{rp_id}"
            or doc.get("crossOrigin", False) is not False or "topOrigin" in doc):
        raise WrongOrigin("Wrong WebAuthn type/origin or cross-origin ceremony; start again on the gate.")
    if not hmac.compare_digest(decode(doc.get("challenge"), maximum=32), challenge):
        raise VerificationError("Challenge does not match; start a new ceremony.")
    if len(challenge) != 32:
        raise VerificationError("A ceremony requires a 32-byte server challenge.")
    return raw


def _auth(raw: bytes, rp_id: str, *, registering: bool) -> tuple[int, int]:
    if len(raw) < 37 or not hmac.compare_digest(raw[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise VerificationError("RP ID hash does not match the gate.")
    flags, counter = raw[32], struct.unpack(">I", raw[33:37])[0]
    if flags & 5 != 5:
        raise VerificationError("User presence and user verification are required; use your passkey again.")
    if flags & 0x22 or (flags & 0x10 and not flags & 0x08):
        raise VerificationError("Invalid authenticator flags.")
    if bool(flags & 0x40) != registering or flags & 0x80:
        raise VerificationError("Unexpected attestation/extensions; start a ceremony without extensions.")
    if not registering and len(raw) != 37:
        raise VerificationError("Unexpected trailing authenticator data.")
    return counter, flags


@dataclass(frozen=True)
class RegisteredKey:
    credential_id: str
    algorithm: int
    public_key: str
    counter: int
    aaguid: str


def registration(response: dict[str, Any], challenge: bytes, rp_id: str) -> RegisteredKey:
    _client(response.get("clientDataJSON"), challenge, rp_id, "webauthn.create")
    raw = decode(response.get("authenticatorData"), maximum=4096)
    counter, _ = _auth(raw, rp_id, registering=True)
    if len(raw) < 55:
        raise VerificationError("Truncated attested credential data.")
    length = int.from_bytes(raw[53:55], "big")
    if not 1 <= length <= 1024 or len(raw) <= 55 + length:
        raise VerificationError("Invalid credential id length.")
    credential = raw[55:55 + length]
    if decode(response.get("rawId"), maximum=1024) != credential:
        raise VerificationError("Credential id does not match attested credential data.")
    algorithm, pem, consumed = cose_spki(raw[55 + length:])
    if 55 + length + consumed != len(raw):
        raise VerificationError("Trailing attested credential data.")
    return RegisteredKey(encode(credential), algorithm, pem, counter, raw[37:53].hex())


def assertion(response: dict[str, Any], challenge: bytes, rp_id: str,
              credential: RegisteredKey) -> int:
    client = _client(response.get("clientDataJSON"), challenge, rp_id, "webauthn.get")
    if decode(response.get("rawId"), maximum=1024) != decode(credential.credential_id, maximum=1024):
        raise UnknownCredential("Unknown credential; enroll this passkey over SSH.")
    raw = decode(response.get("authenticatorData"), maximum=4096)
    counter, _ = _auth(raw, rp_id, registering=False)
    if (counter or credential.counter) and counter <= credential.counter:
        raise VerificationError("Passkey counter did not advance; start a new ceremony or inspect the device.")
    signature = decode(response.get("signature"), maximum=512)
    signed = raw + hashlib.sha256(client).digest()
    try:
        key = serialization.load_pem_public_key(credential.public_key.encode())
        if credential.algorithm == -7 and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif credential.algorithm == -8 and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, signed)
        elif credential.algorithm == -257 and isinstance(key, rsa.RSAPublicKey) and 2048 <= key.key_size <= 4096:
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise VerificationError("Credential algorithm/key type is not supported; enroll again.")
    except VerificationError:
        raise
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise BadSignature("Passkey signature is invalid; start a new ceremony.") from exc
    return counter
