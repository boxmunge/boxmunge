# SPDX-License-Identifier: Apache-2.0
"""Verification uses the exact request bytes, before business code runs."""
import base64
import hashlib
import math
import re
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NAMES = {"key-id", "project", "principal", "approval", "timestamp", "expires", "nonce", "signature"}
PATH = re.compile(r"/(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/)*[A-Za-z0-9_.-]*")
DECIMAL = re.compile(r"0|[1-9][0-9]{0,15}")
ULID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")


class VerificationError(ValueError):
    pass


def decode(value, length):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise VerificationError("Invalid base64url value.")
    raw = base64.urlsafe_b64decode(value + "=" * ((-len(value)) % 4))
    if len(raw) != length or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        raise VerificationError("Invalid base64url length or encoding.")
    return raw


def valid_target(target):
    if not isinstance(target, str) or len(target) > 8192 or "#" in target or "\\" in target:
        return False
    path, separator, query = target.partition("?")
    if (len(path) > 256 or not PATH.fullmatch(path) or "//" in path
            or any(part in (".", "..") for part in path.split("/"))):
        return False
    if not separator:
        return True
    if not query or not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@/?%\-]+", query):
        return False
    return not re.search(r"%(?![0-9A-Fa-f]{2})", query)


def verify_request(method, path, body, headers, *, audience, keys, claim_nonce, now=None):
    """headers is a sequence of pairs so duplicate headers can be refused.

    keys maps SHA256 key ids to raw 32-byte public keys. claim_nonce(key,
    nonce, expires) must atomically insert a unique pair in a shared, durable,
    bounded store and return True. False, failure or capacity exhaustion denies
    the request. It is called only after the signature has been verified.
    """
    try:
        values = {}
        pairs = headers.items() if hasattr(headers, "items") else headers
        for name, value in pairs:
            if isinstance(name, bytes):
                name = name.decode("ascii")
            if not isinstance(name, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
                raise VerificationError("Invalid header name.")
            name = name.lower()
            if not name.startswith("boxmunge-"):
                continue
            name = name.removeprefix("boxmunge-")
            if isinstance(value, bytes):
                value = value.decode("ascii")
            if name not in NAMES or name in values or not isinstance(value, str) or not re.fullmatch(r"[!-~]{1,256}", value):
                raise VerificationError("Unknown, duplicate or malformed signed header.")
            values[name] = value
        if set(values) != NAMES:
            raise VerificationError("Missing signed request headers.")
        if (method not in ("GET", "POST") or not valid_target(path)
                or not isinstance(body, bytes) or len(body) > 16384 or (method == "GET" and body)):
            raise VerificationError("Invalid admin method, path or body size.")
        if str(uuid.UUID(values["project"])) != values["project"] or values["project"] != audience:
            raise VerificationError("Request belongs to another project.")
        if (not re.fullmatch(r"(?:plugin|project):[a-z0-9][a-z0-9-]{0,62}", values["principal"])
                or (method == "POST" and values["principal"].startswith("project:"))):
            raise VerificationError("Invalid plugin principal.")
        if ((method == "GET" and values["approval"] != "-")
                or (method == "POST" and not ULID.fullmatch(values["approval"]))):
            raise VerificationError("Invalid action approval id.")
        if not DECIMAL.fullmatch(values["timestamp"]) or not DECIMAL.fullmatch(values["expires"]):
            raise VerificationError("Invalid request time.")
        timestamp, expires = int(values["timestamp"]), int(values["expires"])
        if max(timestamp, expires) > 2**53 - 1:
            raise VerificationError("Request time is outside the supported integer range.")
        clock = time.time() if now is None else now
        if not math.isfinite(clock) or expires - timestamp != 60 or timestamp > clock + 5 or clock > expires:
            raise VerificationError("Request expired or its clock is wrong.")
        decode(values["nonce"], 32)
        key = keys.get(values["key-id"])
        if key is None or hashlib.sha256(key).hexdigest() != values["key-id"]:
            raise VerificationError("Signing key is unknown. Reload the platform public key file.")
        signed = ("\n".join(["boxmunge-app-v1", values["key-id"], method, path,
            hashlib.sha256(body).hexdigest(), values["project"], values["principal"], values["approval"],
            values["timestamp"], values["expires"], values["nonce"]]) + "\n").encode()
        Ed25519PublicKey.from_public_bytes(key).verify(decode(values["signature"], 64), signed)
        try:
            if claim_nonce(values["key-id"], values["nonce"], expires + 5) is not True:
                raise VerificationError("Request was replayed or replay storage is full.")
            if method == "POST" and claim_nonce("approval:" + audience, values["approval"], timestamp + 86400) is not True:
                raise VerificationError("This approval has already been recorded or replay storage is full.")
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError("Replay storage did not commit. Inspect the app logs before retrying.") from exc
        return {"project": values["project"], "principal": values["principal"],
                "approval": None if values["approval"] == "-" else values["approval"], "expires": expires}
    except VerificationError:
        raise
    except (ValueError, TypeError, KeyError, InvalidSignature, UnicodeError) as exc:
        raise VerificationError("Request signature or signed fields are invalid.") from exc
