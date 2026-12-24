# SPDX-License-Identifier: Apache-2.0
"""What the access files share: ids, other single values and the error, each defined once.

A registered thing is `<prefix>_<ULID>`, the ULID in lowercase. An id is
opaque: it never carries a name, a key or a type of principal. The platform's
own services have fixed `svc:<name>` ids instead and are never registered.

Every check takes the value and the field it came from, returns the value, and
raises a ValueError naming the field.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Mapping

from boxmunge.paths import validate_project_name
from boxmunge.ulid import generate_ulid

ACCESS_FILE = "config/access.yml"


class AccessFileError(ValueError):
    """An access file cannot be used, or a change to it cannot be written."""


# Crockford base 32, lowercase. A 48-bit time makes the first character 0-7.
ULID_PATTERN = "[0-7][0-9a-hjkmnp-tv-z]{25}"


class IdKind(Enum):
    """Every kind of registered id; the value is its prefix."""

    PRINCIPAL = "pr"
    CREDENTIAL = "cr"
    GRANT = "gr"
    PROJECT = "pj"
    PAIRING = "pa"
    REQUEST = "rq"
    RECEIPT = "ap"

    @property
    def pattern(self) -> str:
        """A regular expression for the whole id, without anchors."""
        return f"{self.value}_{ULID_PATTERN}"


_COMPILED = {kind: re.compile(kind.pattern) for kind in IdKind}

SERVICES = frozenset({"job-worker", "gate", "upgrade-shim"})
_TIMER_ID = re.compile(r"svc:timer:[a-z0-9][a-z0-9-]{0,62}")


def mint(kind: IdKind) -> str:
    """A new id of *kind*."""
    return check_id(kind, f"{kind.value}_{generate_ulid().lower()}", "new id")


def is_id(kind: IdKind, value: object) -> bool:
    return isinstance(value, str) and _COMPILED[kind].fullmatch(value) is not None


def check_id(kind: IdKind, value: object, field: str) -> str:
    """*value* if it is an id of *kind*; else a ValueError naming *field*."""
    if not is_id(kind, value):
        raise ValueError(f"{field} must be a {kind.name.lower()} id: {kind.value}_ and a lowercase ULID.")
    return value


def service_id(name: str) -> str:
    if name not in SERVICES:
        raise ValueError(f"Unknown platform service {name!r}. Services: {', '.join(sorted(SERVICES))}.")
    return f"svc:{name}"


def timer_id(unit: str) -> str:
    """The id of a systemd timer, from its unit name without the suffix."""
    value = f"svc:timer:{unit}"
    if not is_service_id(value):
        raise ValueError(f"Invalid timer unit name {unit!r}.")
    return value


def is_service_id(value: object) -> bool:
    return isinstance(value, str) and (value.removeprefix("svc:") in SERVICES and value.startswith("svc:")
                                       or _TIMER_ID.fullmatch(value) is not None)


# --- other values -----------------------------------------------------------

_HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")
FINGERPRINT_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_NONCE_RE = re.compile(r"[0-9a-f]{32}")
_TIME = "%Y-%m-%dT%H:%M:%SZ"
_TIME_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", re.ASCII)
_TEXT_MAX = 500


def parse_time(value: object, path: str = "time") -> datetime:
    if isinstance(value, str) and _TIME_RE.fullmatch(value):
        try:
            return datetime.strptime(value, _TIME).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError(f"{path} must be a quoted UTC time such as '2026-01-31T09:00:00Z'.")


def format_time(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise ValueError("A time in the access files needs a time zone.")
    return moment.astimezone(timezone.utc).strftime(_TIME)


def time_text(value, path):
    parse_time(value, path)
    return value


def text(value, path):
    if not isinstance(value, str) or not value.strip() or len(value) > _TEXT_MAX or not value.isprintable():
        raise ValueError(f"{path} must be one printable line of 1 to {_TEXT_MAX} characters.")
    return value


def nonempty(value, path):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{path} must be a nonempty string.")
    return value


def hash_text(value, path):
    if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
        raise ValueError(f"{path} must be sha256: and 64 lowercase hex characters.")
    return value


def nonce_text(value, path):
    if not isinstance(value, str) or not _NONCE_RE.fullmatch(value):
        raise ValueError(f"{path} must be 32 lowercase hex characters or null.")
    return value


def true_or_false(value, path):
    if type(value) is not bool:
        raise ValueError(f"{path} must be true or false.")
    return value


def plugin_name(value, path):
    try:
        validate_project_name(value)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    return value


def id_of(kind: IdKind):
    return lambda value, path: check_id(kind, value, path)


def one_of(allowed):
    def check(value, path):
        if not isinstance(value, str) or value not in allowed:
            raise ValueError(f"{path} must be {' or '.join(allowed)}.")
        return value
    return check


# What a later release may add to a list of values: a short word, or an SSH key type.
WORD_RE = re.compile(r"[a-z][a-z0-9_-]{0,39}")
KEY_TYPE_RE = re.compile(r"(?:ssh|ecdsa-sha2)-[a-z0-9-]{1,60}(?:@openssh\.com)?|sk-[a-z0-9-]{1,60}@openssh\.com")


def one_of_or_later(allowed, form):
    """One of *allowed*, or a value in the *form* a later release would give a new one."""
    def check(value, path):
        return value if isinstance(value, str) and form.fullmatch(value) else one_of(allowed)(value, path)
    return check


def nullable(check):
    return lambda value, path: None if value is None else check(value, path)


def unique_list(check):
    def names(value, path):
        if not isinstance(value, list):
            raise ValueError(f"{path} must be a list.")
        found = tuple(check(item, f"{path}[{n}]") for n, item in enumerate(value))
        if len(set(found)) != len(found):
            raise ValueError(f"{path} must not repeat a name.")
        return found
    return names


def data_name(value, path):
    # Imported here: admin_manifest loads the action API, which may itself use these ids.
    from boxmunge.admin_manifest import NAME

    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f"{path} must name one data endpoint: lowercase letters, digits and underscores.")
    return value


# --- public keys ------------------------------------------------------------

# Key type -> the number of fields in its blob, the type included.
KEY_KINDS: Mapping[str, int] = MappingProxyType({
    "ssh-ed25519": 2, "ssh-rsa": 3,
    "ecdsa-sha2-nistp256": 3, "ecdsa-sha2-nistp384": 3, "ecdsa-sha2-nistp521": 3,
    "sk-ssh-ed25519@openssh.com": 3, "sk-ecdsa-sha2-nistp256@openssh.com": 4,
})


@dataclass(frozen=True)
class PublicKey:
    kind: str
    line: str                # "<type> <base64>", no comment
    fingerprint: str         # as ssh-keygen -l prints it


def parse_public_key(kind: object, encoded: object, path: str = "public key") -> PublicKey:
    """The key of an authorized_keys line or an SSH_USER_AUTH line, checked."""
    if not isinstance(kind, str) or kind not in KEY_KINDS:
        raise ValueError(f"{path} has an unsupported key type. Supported: {', '.join(KEY_KINDS)}.")
    try:
        blob = base64.b64decode(encoded, validate=True) if isinstance(encoded, str) else b""
    except (binascii.Error, ValueError):
        blob = b""
    parts, rest = [], blob
    while len(rest) >= 4 and len(rest) - 4 >= (size := int.from_bytes(rest[:4], "big")):
        parts.append(rest[4:4 + size])
        rest = rest[4 + size:]
    sound = (not rest and len(parts) == KEY_KINDS[kind] and parts[0] == kind.encode() and all(parts)
             and base64.b64encode(blob).decode() == encoded)
    if sound and "ed25519" in kind:
        sound = len(parts[1]) == 32
    if sound and "ecdsa" in kind:
        sound = parts[1] == re.search(r"nistp\d+", kind)[0].encode()
    if not sound:
        raise ValueError(f"{path} is not a valid {kind} public key.")
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return PublicKey(kind, f"{kind} {encoded}", f"SHA256:{digest}")
