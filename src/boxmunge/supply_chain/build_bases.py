# SPDX-License-Identifier: Apache-2.0
"""The registry bases a Dockerfile builds on: its `FROM` refs, expanded.

Each `FROM` names an earlier stage, `scratch`, an image this box builds
(`boxmunge.invalid/...`) or a registry image. Only registry images are
bases: they are what the ledger records and the overlay pins (a BuildKit
named context per base). A `FROM` naming a stage of the same Dockerfile is
never a base, whichever line declares the stage. Flags (`--platform=...`)
are dropped.

A build ARG in a `FROM` is expanded from the global ARGs (those declared
before the first `FROM`), each the build's `args` value when compose gives
one, else its default. `$NAME`, `${NAME}`, `${NAME:-word}`, `${NAME-word}`,
`${NAME:+word}` and `${NAME+word}` are understood. An ARG with no value, or
any other form, leaves the ref unexpanded: it is reported, with the reason,
and never recorded (a base is pinned by the ref it resolves to, which the
box cannot tell).
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from boxmunge.compose_images import is_platform_image

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_VAR = re.compile(rf"\$(?:\{{({_NAME})(?:(:?[-+])([^}}$]*))?\}}|({_NAME}))")


@dataclass(frozen=True)
class FromLine:
    """A registry base: `raw` as the Dockerfile writes it, `ref` expanded,
    or None with `why` when it cannot be."""

    raw: str
    ref: str | None
    why: str = ""


class _Unset(Exception):
    pass


def _instructions(text: str) -> list[tuple[str, str]]:
    """(INSTRUCTION, rest) of each instruction, continuation lines joined and
    comment lines dropped."""
    out: list[tuple[str, str]] = []
    pending = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or (not stripped and not pending):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        joined = (pending + stripped).strip()
        pending = ""
        if joined:
            word, _, rest = joined.partition(" ")
            out.append((word.upper(), rest.strip()))
    if pending.strip():
        word, _, rest = pending.strip().partition(" ")
        out.append((word.upper(), rest.strip()))
    return out


def _expand(value: str, known: Mapping[str, str | None]) -> str:
    """`value` with every ARG reference expanded. Raises _Unset naming the
    first one with no value, ValueError for a form not understood."""
    def one(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(4)
        op, word = m.group(2), m.group(3) or ""
        current = known.get(name)
        if op in (":-", "-"):
            empty_counts = op == ":-"
            if current is None or (empty_counts and current == ""):
                return word
            return current
        if op in (":+", "+"):
            empty_counts = op == ":+"
            if current is None or (empty_counts and current == ""):
                return ""
            return word
        if current is None:
            raise _Unset(name)
        return current
    expanded = _VAR.sub(one, value)
    if "$" in expanded:
        raise ValueError(f"{value!r} uses a build-ARG form this check does not read")
    return expanded


def _arg_pairs(rest: str) -> list[tuple[str, str | None]]:
    pairs: list[tuple[str, str | None]] = []
    for token in rest.split():
        name, eq, default = token.partition("=")
        if len(default) >= 2 and default[0] == default[-1] and default[0] in "'\"":
            default = default[1:-1]
        pairs.append((name, default if eq else None))
    return pairs


def _from_parts(rest: str) -> tuple[str, str | None]:
    """(image, stage name) of a FROM's arguments, flags dropped."""
    words = [w for w in rest.split() if not w.startswith("--")]
    if not words:
        raise ValueError("FROM names no image")
    stage = words[2] if len(words) >= 3 and words[1].upper() == "AS" else None
    return words[0], stage


def dockerfile_bases(text: str, args: Mapping[str, str | None]) -> list[FromLine]:
    """The registry bases of a Dockerfile `text`, in order and each once,
    built with the build `args` (compose's `build.args`; None: no value).
    Raises ValueError for a FROM with no image."""
    instructions = _instructions(text)
    stages = {stage.lower() for word, rest in instructions if word == "FROM"
              for stage in [_from_parts(rest)[1]] if stage}
    known: dict[str, str | None] = {}
    bases: list[FromLine] = []
    seen_from = False
    for word, rest in instructions:
        if word == "ARG" and not seen_from:
            for name, default in _arg_pairs(rest):
                if name in args:
                    known[name] = args[name]
                elif default is not None:
                    try:
                        known[name] = _expand(default, known)
                    except (_Unset, ValueError):
                        known[name] = None
                else:
                    known[name] = None
        if word != "FROM":
            continue
        seen_from = True
        raw, _stage = _from_parts(rest)
        try:
            ref = _expand(raw, known)
        except _Unset as e:
            line = FromLine(raw, None, f"the build ARG {e} has no value here")
        except ValueError as e:
            line = FromLine(raw, None, str(e))
        else:
            if ref.lower() in stages or ref.lower() == "scratch" or is_platform_image(ref):
                continue
            line = FromLine(raw, ref)
        if line not in bases:
            bases.append(line)
    return bases
