# SPDX-License-Identifier: Apache-2.0
"""Set the off-site keys of boxmunge.yml, keeping the rest as written.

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


def _line(key: str, value: str) -> str:
    return f"{key}: {json.dumps(value)}\n"   # a JSON string is a YAML string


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
        key = match[1]
        i += 1
        while i < len(lines) and lines[i][:1] in (" ", "\t"):
            i += 1   # the value's own indented lines
        if key in done:
            continue   # a repeated key: the first place holds the value
        done.add(key)
        if values[key] is not None:
            out.append(_line(key, values[key]))
        if key == "backup_remote":
            for other, value in values.items():
                if other not in present and other not in done and value is not None:
                    out.append(_line(other, value))
                    done.add(other)
    rest = [_line(k, v) for k, v in values.items() if k not in done and v is not None]
    if rest and out and not out[-1].endswith("\n"):
        out.append("\n")
    return "".join(out + rest)


def with_remote(text: str, values: dict[str, str | None]) -> str:
    """boxmunge.yml's text with `values` set (None: removed). Raises EditError."""
    unknown = set(values) - set(KEYS)
    if unknown:
        raise EditError(f"only {', '.join(KEYS)} are set here, not {', '.join(sorted(unknown))}")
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
