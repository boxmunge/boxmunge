# SPDX-License-Identifier: Apache-2.0
"""The registry images a Dockerfile builds with: its `FROM` refs, expanded,
the images its `COPY --from` / `ADD --from` and `RUN --mount=...,from=`
name, and its BuildKit frontend.

Each `FROM` names an earlier stage, `scratch`, an image this box builds
(`boxmunge.invalid/...`) or a registry image. Only registry images are
bases: they are what the ledger records and the overlay pins (a BuildKit
named context per base). A `FROM` naming a stage of the same Dockerfile is
never a base, whichever line declares the stage. Flags (`--platform=...`)
are dropped.

A `FROM` naming one of the build's own `additional_contexts` (matched as
BuildKit matches it, by refs.context_name) is that context, never a
registry lookup: it carries the context's value. Heredoc bodies
(`RUN <<EOF` ... `EOF`) are not instructions and are skipped.

A `--from` (of COPY, ADD, or a RUN mount) that names neither a stage (by
name or index) nor one of the build's additional contexts is a registry
image, a base like a FROM: BuildKit resolves it the same way, named
contexts included, so one named context pins both. An ONBUILD line is
another build's and is skipped.

The frontend is the image `# syntax=<ref>` (a parser directive at the top
of the file) names, or the build's `args` BUILDKIT_SYNTAX, which BuildKit
prefers. It is a base with `frontend` set, recorded under
refs.frontend_key: BuildKit runs it as the build program and resolves it
from its registry on each build, so it is pinned by BUILDKIT_SYNTAX at a
digest (compose_approved), never by a named context.

A build ARG in a `FROM` is expanded from the global ARGs (those declared
before the first `FROM`), each the build's `args` value when compose gives
one, else its default. In a `--from` it is expanded from the ARGs its
stage declares (a global one's value when the stage names it without a
default); one an ENV of the stage sets is not read. `$NAME`, `${NAME}`, `${NAME:-word}`, `${NAME-word}`,
`${NAME:+word}` and `${NAME+word}` are understood. An ARG with no value, or
any other form, leaves the ref unexpanded: it is reported, with the reason,
and never recorded (a base is pinned by the ref it resolves to, which the
box cannot tell).
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from boxmunge.compose_images import is_platform_image
from boxmunge.supply_chain.refs import context_name

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_HEREDOC = re.compile(r"<<-?([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")
_VAR = re.compile(rf"\$(?:\{{({_NAME})(?:(:?[-+])([^}}$]*))?\}}|({_NAME}))")
# A parser directive, as BuildKit reads one at the top of the file.
_DIRECTIVE = re.compile(r"#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*")
SYNTAX_ARG = "BUILDKIT_SYNTAX"


@dataclass(frozen=True)
class FromLine:
    """A base: `raw` as the Dockerfile writes it, `ref` expanded, or None
    with `why` when it cannot be; `context` the value of the build's own
    additional context it names, if it names one; `frontend` for the
    build's BuildKit frontend. `via` says which instruction names it
    (FROM, COPY --from, RUN --mount from, # syntax, BUILDKIT_SYNTAX), for
    the operator; one ref named by several is one base."""

    raw: str
    ref: str | None
    why: str = ""
    context: str | None = None
    frontend: bool = False
    via: str = field(default="FROM", compare=False)


class _Unset(Exception):
    pass


def _instructions(text: str) -> list[tuple[str, str]]:
    """(INSTRUCTION, rest) of each instruction, continuation lines joined,
    comment lines and heredoc bodies dropped."""
    out: list[tuple[str, str]] = []
    pending = ""
    ends: list[str] = []
    for line in text.splitlines():
        if ends:
            if line.strip() == ends[0]:
                ends.pop(0)
            continue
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
            ends = [m.group(2) for m in _HEREDOC.finditer(rest)]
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


def _context_names(contexts: Mapping[str, str]) -> dict[str, str]:
    names: dict[str, str] = {}
    for key, value in contexts.items():
        try:
            names[context_name(key)] = value
        except ValueError:
            names[key] = value
    return names


def _named(ref: str, named: Mapping[str, str]) -> str | None:
    if ref in named:
        return named[ref]
    try:
        return named.get(context_name(ref))
    except ValueError:
        return None


def syntax_directive(text: str) -> str | None:
    """The `# syntax=` parser directive's value, or None: directives are
    the comment lines at the very top of the file (after an optional BOM
    and `#!` line), up to the first line that is not one."""
    lines = text.removeprefix("\ufeff").split("\n")
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    for line in lines:
        m = _DIRECTIVE.fullmatch(line.strip())
        if m is None:
            return None
        if m.group(1).lower() == "syntax":
            return m.group(2)
    return None


def _frontend(text: str, args: Mapping[str, str | None]) -> FromLine | None:
    if SYNTAX_ARG in args:
        value = args[SYNTAX_ARG]
        if value is None or not value.strip():
            return FromLine(SYNTAX_ARG, None, f"build.args {SYNTAX_ARG} has no value here",
                            frontend=True, via=SYNTAX_ARG)
        return FromLine(value, value.strip(), frontend=True, via=SYNTAX_ARG)
    value = syntax_directive(text)
    return None if value is None else FromLine(value, value, frontend=True, via="# syntax")


def _from_flags(word: str, rest: str) -> list[tuple[str, str]]:
    """(via, value) of each image a COPY, ADD or RUN line names by --from."""
    found: list[tuple[str, str]] = []
    for token in rest.split():
        if not token.startswith("--"):
            break
        flag, _, value = token.partition("=")
        if word in ("COPY", "ADD") and flag.lower() == "--from" and value:
            found.append((f"{word} --from", value))
        elif word == "RUN" and flag.lower() == "--mount":
            for part in value.split(","):
                key, _, item = part.partition("=")
                if key.strip().lower() == "from" and item:
                    found.append(("RUN --mount from", item.strip()))
    return found


@dataclass
class _Reader:
    """One pass over a Dockerfile's instructions (dockerfile_bases)."""

    args: Mapping[str, str | None]
    named: Mapping[str, str]
    stages: set[str]
    known: dict[str, str | None] = field(default_factory=dict)    # global ARGs
    visible: dict[str, str | None] = field(default_factory=dict)  # this stage's
    by_env: set[str] = field(default_factory=set)
    bases: list[FromLine] = field(default_factory=list)

    def declare(self, rest: str, into: dict[str, str | None]) -> None:
        for name, default in _arg_pairs(rest):
            if name in self.args:
                into[name] = self.args[name]
            elif default is None:
                into[name] = self.known.get(name) if into is self.visible else None
            else:
                try:
                    into[name] = _expand(default, into)
                except (_Unset, ValueError):
                    into[name] = None
            self.by_env.discard(name)

    def add(self, line: FromLine) -> None:
        if line not in self.bases:
            self.bases.append(line)

    def image(self, raw: str, via: str, known: Mapping[str, str | None]) -> None:
        """A FROM's or a --from's `raw`: a base, unless a stage, scratch or
        one of the box's own images."""
        shadowed = sorted({m.group(1) or m.group(4) for m in _VAR.finditer(raw)}
                          & self.by_env)
        if shadowed:
            self.add(FromLine(raw, None, f"{via} {raw} uses {shadowed[0]}, which an ENV of "
                                         f"its stage sets", via=via))
            return
        try:
            ref = _expand(raw, known)
        except _Unset as e:
            self.add(FromLine(raw, None, f"the build ARG {e} has no value here", via=via))
            return
        except ValueError as e:
            self.add(FromLine(raw, None, str(e), via=via))
            return
        if ref.lower() in self.stages or ref.lower() == "scratch" or is_platform_image(ref) \
                or (via != "FROM" and ref.isdigit()):
            return
        self.add(FromLine(raw, ref, context=_named(ref, self.named), via=via))


def dockerfile_bases(text: str, args: Mapping[str, str | None],
                     contexts: Mapping[str, str]) -> list[FromLine]:
    """The bases of a Dockerfile `text`, in order and each once, built with
    the build `args` (compose's `build.args`; None: no value) and its
    `contexts` (compose's `build.additional_contexts`, name -> value): its
    frontend first, then each FROM and --from image as it comes. Raises
    ValueError for a FROM with no image."""
    instructions = _instructions(text)
    stages = {stage.lower() for word, rest in instructions if word == "FROM"
              for stage in [_from_parts(rest)[1]] if stage}
    reader = _Reader(args, _context_names(contexts), stages)
    frontend = _frontend(text, args)
    if frontend is not None:
        reader.add(frontend)
    seen_from = False
    for word, rest in instructions:
        if word == "ARG":
            reader.declare(rest, reader.visible if seen_from else reader.known)
        elif word == "ENV" and seen_from:
            reader.by_env.update(_env_names(rest))
        elif word == "FROM":
            seen_from = True
            reader.visible, reader.by_env = {}, set()
            reader.image(_from_parts(rest)[0], "FROM", reader.known)
        elif seen_from and word in ("COPY", "ADD", "RUN"):
            for via, value in _from_flags(word, rest):
                reader.image(value, via, reader.visible)
    return reader.bases


def _env_names(rest: str) -> set[str]:
    """The names an ENV sets (`ENV a=1 b=2`, or the legacy `ENV a 1`)."""
    words = rest.split()
    if words and "=" not in words[0]:
        return {words[0]}
    return {w.partition("=")[0] for w in words if "=" in w}
