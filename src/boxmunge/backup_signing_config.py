# SPDX-License-Identifier: Apache-2.0
"""The backup_signing block of boxmunge.yml, parsed and checked.

    backup_signing:
      trusted:                 # other boxes' signing keys, trusted at restore
        - key: bmsig-ed25519:...
          label: old-box       # the operator's own note; never signed
      max_size: 100G           # the largest snapshot the signer hashes

The block and both settings are optional. Only root edits it, by hand: no
installer, upgrade or command writes it, and `--trust-key` trusts a key for
one run only. A key is the text `backup-key show` prints. max_size is a whole
number of MiB or GiB ("500M", "100G"), from 1M to 16384G; unset, 100G.

No message holds a value: boxmunge.yml carries secrets (see config_values).
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any

BLOCK = "backup_signing"
KEY_PREFIX = "bmsig-ed25519:"
KEY_MUST_BE = f"a signing key as `backup-key show` prints it ({KEY_PREFIX}...)"
SIZE_MUST_BE = "a whole number of MiB or GiB such as 500M or 100G, from 1M to 16384G"
LABEL_MAX = 100
MIB = 1024 * 1024
GIB = 1024 * MIB
DEFAULT_MAX_SIZE = 100 * GIB
MAX_SIZE_CEILING = 16384 * GIB

_KEY_BODY = re.compile(r"[A-Za-z0-9_-]{43}")
_SIZE = re.compile(r"([1-9][0-9]{0,6})([MG])")


def raw_public_key(text: Any) -> bytes:
    """The 32 bytes of an Ed25519 public key in its text form
    (KEY_PREFIX + base64url, no padding). Only the canonical form is
    accepted, so one key has one text. Raises ValueError (KEY_MUST_BE)."""
    body = text[len(KEY_PREFIX):] if isinstance(text, str) and text.startswith(KEY_PREFIX) else ""
    if not _KEY_BODY.fullmatch(body):
        raise ValueError(KEY_MUST_BE)
    try:
        raw = base64.urlsafe_b64decode(body + "=")
    except (binascii.Error, ValueError):
        raise ValueError(KEY_MUST_BE) from None
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode().rstrip("=") != body:
        raise ValueError(KEY_MUST_BE)
    return raw


def parse_size(value: Any) -> int:
    """Bytes for a max_size value. Raises ValueError (SIZE_MUST_BE)."""
    match = _SIZE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(SIZE_MUST_BE)
    size = int(match[1]) * (GIB if match[2] == "G" else MIB)
    if size > MAX_SIZE_CEILING:
        raise ValueError(SIZE_MUST_BE)
    return size


@dataclass(frozen=True)
class TrustedKey:
    key: str     # the canonical text form
    label: str   # "" when the operator gave none


@dataclass(frozen=True)
class SigningSettings:
    trusted: tuple[TrustedKey, ...]
    max_size: int   # bytes


def _entry_problem(entry: Any) -> tuple[str, str] | None:
    """(the entry's setting below it, what is wrong), or None."""
    if not isinstance(entry, dict) or "key" not in entry or set(entry) - {"key", "label"}:
        return "", "must be a mapping of key and an optional label"
    try:
        raw_public_key(entry["key"])
    except ValueError:
        return ".key", f"must be {KEY_MUST_BE}"
    label = entry.get("label", "")
    if not isinstance(label, str) or len(label) > LABEL_MAX or not label.isprintable():
        return ".label", f"must be one line of text, at most {LABEL_MAX} characters"
    return None


def setting_problems(config: dict[str, Any]) -> list[tuple[str, str]]:
    """(setting, what is wrong) for each wrong setting of the block."""
    if BLOCK not in config:
        return []
    block = config[BLOCK]
    if not isinstance(block, dict) or set(block) - {"trusted", "max_size"}:
        return [(BLOCK, "must be a mapping of trusted and max_size")]
    problems: list[tuple[str, str]] = []
    trusted = block.get("trusted", [])
    if not isinstance(trusted, list):
        problems.append((f"{BLOCK}.trusted", "must be a list of {key, label} entries"))
    else:
        for i, entry in enumerate(trusted):
            if (wrong := _entry_problem(entry)) is not None:
                problems.append((f"{BLOCK}.trusted[{i}]{wrong[0]}", wrong[1]))
    if "max_size" in block:
        try:
            parse_size(block["max_size"])
        except ValueError:
            problems.append((f"{BLOCK}.max_size", f"must be {SIZE_MUST_BE}"))
    return problems


def signing_settings(config: dict[str, Any]) -> SigningSettings:
    """The block, typed. Raises ValueError naming each wrong setting."""
    problems = setting_problems(config)
    if problems:
        raise ValueError("; ".join(f"'{name}' in boxmunge.yml {what}" for name, what in problems))
    block = config.get(BLOCK, {})
    trusted = tuple(TrustedKey(e["key"], e.get("label", "")) for e in block.get("trusted", []))
    max_size = parse_size(block["max_size"]) if "max_size" in block else DEFAULT_MAX_SIZE
    return SigningSettings(trusted=trusted, max_size=max_size)
