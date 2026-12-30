# SPDX-License-Identifier: Apache-2.0
"""Set the off-site keys (and the pushover, alerts and crowdsec blocks) of
boxmunge.yml, keeping the rest as written.

boxmunge.yml is the operator's file, with comments, so it is edited line
by line rather than dumped: a top-level ``key:`` line (and any indented
lines under it) is replaced in place, a missing key is added after
backup_remote, and a key set to None is removed. The result is then parsed
and must equal the old document with exactly these changes; anything else
(an unusual layout the line edit misread) raises EditError, and nothing
is written.
"""
from __future__ import annotations

import json
import re
from typing import Any

import yaml

KEYS = ("backup_remote", "backup_remote_max_age", "backup_remote_lifecycle")
_TOP = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*:(?:[ \t]|$)")
# A key written quoted (or as a complex key) is the same key to YAML, which
# keeps the last one: the plain line this editor replaces could lose to it.
_QUOTED = re.compile(r"""^(?:\?\s*)?["']([A-Za-z_][A-Za-z0-9_]*)["']\s*:""", re.M)
_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class EditError(ValueError):
    """boxmunge.yml cannot be edited safely. Never holds a value from it."""


def _load(text: str) -> dict[str, Any]:
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise EditError("it is not valid YAML") from e
    if not isinstance(doc, dict):
        raise EditError("it is not a YAML mapping")
    return doc


def _line(key: str, value: str, comment: str = "") -> str:
    return f"{key}: {json.dumps(value)}{comment}\n"   # a JSON string is a YAML string


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)   # a JSON string is a YAML string
    raise EditError(f"a {type(value).__name__} value cannot be written here")


def _block(key: str, value: Any, pad: str) -> list[str]:
    """`key: value` at indent `pad`, mappings and lists in block style."""
    if not _KEY.fullmatch(key):
        raise EditError("a key that is not a plain name cannot be written here")
    if isinstance(value, dict):
        if not value:
            return [f"{pad}{key}: {{}}\n"]
        return [f"{pad}{key}:\n"] + [line for k, v in value.items()
                                      for line in _block(k, v, pad + "  ")]
    if isinstance(value, list):
        if not value:
            return [f"{pad}{key}: []\n"]
        out = [f"{pad}{key}:\n"]
        for item in value:
            if isinstance(item, str):
                out.append(f"{pad}  - {_scalar(item)}\n")
                continue
            if not isinstance(item, dict) or not item:
                raise EditError("a list item that is neither text nor a mapping cannot be "
                                "written here")
            lines = [line for k, v in item.items() for line in _block(k, v, pad + "    ")]
            lines[0] = f"{pad}  - {lines[0][len(pad) + 4:]}"
            out += lines
        return out
    return [f"{pad}{key}: {_scalar(value)}\n"]


def _render(key: str, value: Any, comment: str = "") -> str:
    """A top-level key with a string value, or a block (mappings, lists)."""
    if isinstance(value, (dict, list)):
        lines = _block(key, value, "")
        lines[0] = lines[0].rstrip("\n") + comment + "\n"
        return "".join(lines)
    return _line(key, value, comment)


def _comment(line: str) -> str:
    """The line's trailing `  # comment`, or "". A ` #` counts only where
    cutting there leaves the same value, so a '#' inside quotes is kept out."""
    body = line.rstrip("\n")
    try:
        whole = yaml.safe_load(body)
    except yaml.YAMLError:
        return ""
    for match in re.finditer(r"[ \t]+#", body):
        try:
            if yaml.safe_load(body[:match.start()]) == whole:
                return body[match.start():]
        except yaml.YAMLError:
            continue
    return ""


def _rewrite(text: str, values: dict[str, str | None]) -> str:
    lines = text.splitlines(keepends=True)
    present = {m[1] for m in map(_TOP.match, lines) if m}
    out: list[str] = []
    done: set[str] = set()
    i = 0
    while i < len(lines):
        match = _TOP.match(lines[i])
        if not (match and match[1] in values):
            out.append(lines[i])
            i += 1
            continue
        key, first = match[1], lines[i]
        i += 1
        single = True
        while i < len(lines) and lines[i][:1] in (" ", "\t"):
            i += 1   # the value's own indented lines
            single = False
        if key in done:
            continue   # a repeated key: the first place holds the value
        done.add(key)
        if values[key] is not None:
            out.append(_render(key, values[key], _comment(first) if single else ""))
        if key == "backup_remote":
            for other, value in values.items():
                if other not in present and other not in done and value is not None:
                    out.append(_line(other, value))
                    done.add(other)
    rest = [_render(k, v) for k, v in values.items() if k not in done and v is not None]
    if rest and out and not out[-1].endswith("\n"):
        out.append("\n")
    return "".join(out + rest)


def with_remote(text: str, values: dict[str, str | None]) -> str:
    """boxmunge.yml's text with `values` set (None: removed). Raises EditError."""
    unknown = set(values) - set(KEYS)
    if unknown:
        raise EditError(f"only {', '.join(KEYS)} are set here, not {', '.join(sorted(unknown))}")
    return _edit(text, values)


def with_pushover(text: str, user_key: str, app_token: str) -> str:
    """boxmunge.yml's text with its `pushover:` block replaced (empty
    strings: alerts off, as the shipped file has it). Raises EditError."""
    return _edit(text, {"pushover": {"user_key": user_key, "app_token": app_token}})


def with_alert_channels(text: str, channels: list[dict[str, Any]] | None) -> str:
    """boxmunge.yml's text with its top-level `alerts:` block replaced by
    `{channels: [...]}` (None: the block removed). Raises EditError."""
    if channels is not None and (not isinstance(channels, list)
                                 or not all(isinstance(c, dict) for c in channels)):
        raise EditError("the alert channels must be a list of mappings")
    return _edit(text, {"alerts": None if channels is None else {"channels": channels}})


def _block_comments(text: str, key: str) -> bool:
    """Whether the `key:` line or the indented lines under it hold a comment (a `#` in a
    quoted value counts: refusing is the safe side)."""
    inside = False
    for line in text.splitlines():
        match = _TOP.match(line)
        if match:
            inside = match[1] == key
        elif line[:1] not in (" ", "\t"):
            continue
        if inside and "#" in line:
            return True
    return False


def with_crowdsec_allowlist(text: str, entries: list[str] | None) -> str:
    """boxmunge.yml's text with its `crowdsec:` block replaced by
    `{allowlist: [...]}` (None: the block removed). Raises EditError, also for
    a block with comments: they say whose address is whose, and a
    rewrite would drop them."""
    if _block_comments(text, "crowdsec"):
        raise EditError("its crowdsec block has comments, which a rewrite would lose")
    return _edit(text, {"crowdsec": None if entries is None else {"allowlist": entries}})


def _edit(text: str, values: dict) -> str:
    quoted = sorted({m[1] for m in _QUOTED.finditer(text)} & set(values))
    if quoted:
        raise EditError(f"it writes {', '.join(quoted)} as a quoted key; YAML keeps the last "
                        f"of two spellings, so make it a plain `key:` line first")
    expected = _load(text)
    for key, value in values.items():
        if value is None:
            expected.pop(key, None)
        else:
            expected[key] = value
    new = _rewrite(text, values)
    if _load(new) != expected:
        raise EditError("its layout is one the line edit cannot change safely")
    return new
