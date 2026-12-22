# SPDX-License-Identifier: Apache-2.0
"""The registry images a Dockerfile builds with: its `FROM` refs, expanded,
the images its `COPY --from` / `ADD --from` and `RUN --mount=...,from=`
name, and its BuildKit frontend.

Each `FROM` names an earlier stage, `scratch`, an image this box builds
(`boxmunge.invalid/...`) or a registry image. Only registry images are
bases: they are what the ledger records and the overlay pins (a BuildKit
named context per base). A `FROM` naming a stage declared earlier in the
same Dockerfile is that stage; a name declared only later is a registry
image, as BuildKit reads it. Flags (`--platform=...`)
are dropped.

A `FROM` naming one of the build's own `additional_contexts` (matched as
BuildKit matches it, by refs.context_name) is that context, never a
registry lookup: it carries the context's value. Heredoc bodies
(`RUN <<EOF` ... `EOF`) are not instructions and are skipped.

A `--from` (of COPY, ADD, or a RUN mount) that names neither a stage (by
name or index) nor one of the build's additional contexts is a registry
image, a base like a FROM: BuildKit resolves it the same way, named
contexts included, so one named context pins both. A COPY/ADD `--from`
may name a stage by index; a mount's `from` cannot. BuildKit expands no
variable in a `--from` or mount `from`, so one holding `$` is reported
and not tracked. An ONBUILD trigger of the file is read like its
instruction: BuildKit runs it when a later stage builds FROM that stage.
ONBUILD triggers inside a pulled base image's own config cannot be seen
here; they run as that image's publisher wrote them.

The frontend is the image `# syntax=<ref>` (a parser directive at the top
of the file) names, or the build's `args` BUILDKIT_SYNTAX, which BuildKit
prefers. It is a base with `frontend` set, recorded under
refs.frontend_key: BuildKit runs it as the build program and resolves it
from its registry on each build, so it is pinned by BUILDKIT_SYNTAX at a
digest (compose_approved), never by a named context.

A build ARG in a `FROM` is expanded from the global ARGs (those declared
before the first `FROM`), each the build's `args` value when compose gives
one, else its default. `$NAME`, `${NAME}`, `${NAME:-word}`,
`${NAME-word}`, `${NAME:+word}` and `${NAME+word}` are understood. An ARG with no value, or
any other form, leaves the ref unexpanded: it is reported, with the reason,
and never recorded (a base is pinned by the ref it resolves to, which the
box cannot tell).
"""
from __future__ import annotations

import csv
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
_DIRECTIVES = frozenset({"syntax", "escape", "check"})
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
    """The `# syntax=` parser directive's image, or None, read as BuildKit
    reads directives: lines at the very top of the file (after an optional
    BOM and `#!` line) whose `#` is in column 0 and that name a directive
    BuildKit knows; the first other line ends them. The value's first
    word is the image."""
    lines = text.removeprefix("\ufeff").split("\n")
    if lines and lines[0].startswith("#!"):
        lines = lines[1:]
    for line in lines:
        m = _DIRECTIVE.fullmatch(line.rstrip("\r"))
        if m is None or m.group(1).lower() not in _DIRECTIVES:
            return None
        if m.group(1).lower() == "syntax":
            return m.group(2).split()[0]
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


class UnreadableMount(ValueError):
    """A `--mount=` spec that cannot be read; `spec` is what it said (its first 80
    characters: a spec may be long or carry values, and it is shown and keyed on)."""

    def __init__(self, spec: str, why: object) -> None:
        self.spec = spec if len(spec) <= 80 else spec[:80] + "..."
        super().__init__(f"RUN --mount={self.spec} cannot be read: {why}")


def _mount_from(spec: str) -> str | None:
    """The `from` of one `--mount=` spec (comma-separated key=value
    fields, CSV-quoted as BuildKit reads them), or None when it names
    none. Raises ValueError for a spec that cannot be read."""
    try:
        (fields,) = csv.reader([spec])
    except (csv.Error, ValueError) as e:
        raise UnreadableMount(spec, e) from e
    for item in fields:
        key, _, value = item.partition("=")
        if key.strip().lower() == "from" and value.strip():
            return value.strip()
    return None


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
            source = _mount_from(value)
            if source is not None:
                found.append(("RUN --mount from", source))
    return found


@dataclass
class _Reader:
    """One pass over a Dockerfile's instructions (dockerfile_bases)."""

    args: Mapping[str, str | None]
    named: Mapping[str, str]
    stages: set[str]                       # every stage of the file
    include_platform: bool = False
    known: dict[str, str | None] = field(default_factory=dict)    # global ARGs
    earlier: set[str] = field(default_factory=set)                # stages so far
    bases: list[FromLine] = field(default_factory=list)

    def declare(self, rest: str) -> None:
        for name, default in _arg_pairs(rest):
            if name in self.args:
                self.known[name] = self.args[name]
            elif default is None:
                self.known[name] = None
            else:
                try:
                    self.known[name] = _expand(default, self.known)
                except (_Unset, ValueError):
                    self.known[name] = None

    def add(self, line: FromLine) -> None:
        if line not in self.bases:
            self.bases.append(line)

    def from_line(self, rest: str) -> None:
        """A FROM: a base unless an earlier stage, scratch or the box's own."""
        raw, stage = _from_parts(rest)
        try:
            ref = _expand(raw, self.known)
        except _Unset as e:
            self.add(FromLine(raw, None, f"the build ARG {e} has no value here"))
        except ValueError as e:
            self.add(FromLine(raw, None, str(e)))
        else:
            if not (ref.lower() in self.earlier or ref.lower() == "scratch"
                    or (is_platform_image(ref) and not self.include_platform)):
                self.add(FromLine(raw, ref, context=_named(ref, self.named)))
        if stage:
            self.earlier.add(stage.lower())

    def flag(self, via: str, value: str) -> None:
        """A --from: a base unless a stage (a COPY/ADD one also by index),
        scratch or the box's own. BuildKit expands no variable there."""
        if "$" in value:
            self.add(FromLine(value, None, f"{via} {value} uses a variable, which BuildKit "
                                           f"does not expand there", via=via))
            return
        if value.lower() in self.stages or value.lower() == "scratch" \
                or (is_platform_image(value) and not self.include_platform) or (via != "RUN --mount from" and value.isdigit()):
            return
        self.add(FromLine(value, value, context=_named(value, self.named), via=via))


def dockerfile_bases(text: str, args: Mapping[str, str | None],
                     contexts: Mapping[str, str], *, include_platform: bool = False) -> list[FromLine]:
    """The bases of a Dockerfile `text`, in order and each once, built with
    the build `args` (compose's `build.args`; None: no value) and its
    `contexts` (compose's `build.additional_contexts`, name -> value): its
    frontend first, then each FROM and --from image as it comes (an
    ONBUILD trigger's too). Raises ValueError for a FROM with no image."""
    instructions = _instructions(text)
    stages = {stage.lower() for word, rest in instructions if word == "FROM"
              for stage in [_from_parts(rest)[1]] if stage}
    reader = _Reader(args, _context_names(contexts), stages, include_platform=include_platform)
    frontend = _frontend(text, args)
    if frontend is not None:
        reader.add(frontend)
    seen_from = False
    for word, rest in instructions:
        if word == "ONBUILD":
            inner, _, rest = rest.partition(" ")
            word, rest = inner.upper(), rest.strip()
        if word == "ARG" and not seen_from:
            reader.declare(rest)
        elif word == "FROM":
            seen_from = True
            reader.from_line(rest)
        elif seen_from and word in ("COPY", "ADD", "RUN"):
            try:
                flags = _from_flags(word, rest)
            except UnreadableMount as e:   # reported, never ignored; named by its spec, not the whole RUN line
                reader.add(FromLine(e.spec, None, str(e), via="RUN --mount from"))
                continue
            for via, value in flags:
                reader.flag(via, value)
    return reader.bases


def runtime_base_refs(text: str, args: Mapping[str, str | None],
                      contexts: Mapping[str, str], target: str | None = None) -> set[str]:
    """The registry images whose files reach the stage the build ends at
    (compose's `build.target`, else the last stage), so its running image: the image it is built FROM (followed through any
    earlier stage it names), and every image or stage it COPYs or ADDs
    `--from`, or mounts in a RUN (`--mount=...,from=`: the command can copy
    the mounted files in), each followed the same way. A stage the last
    stage never takes from, and the BuildKit frontend, are build-only.
    `scratch` and this box's own images add nothing. Raises ValueError when
    there is no FROM, `target` names no stage, a mount cannot be read, or a
    ref on the way cannot be expanded."""
    reader = _Reader(args, _context_names(contexts), set())
    stages: list[set[str]] = []            # per stage, in order: the registry refs reaching it
    names: dict[str, int] = {}
    seen_from = False

    def source(value: str, *, by_index: bool = True) -> set[str]:
        """What a name stands for: a stage (by name, or by index where the
        instruction allows one), else a registry image."""
        low = value.lower()
        if low in names:
            return set(stages[names[low]])
        if by_index and value.isdigit() and int(value) < len(stages):
            return set(stages[int(value)])
        if low == "scratch" or is_platform_image(value):
            return set()
        return {value}

    for word, rest in _instructions(text):
        if word == "ONBUILD":
            continue
        if word == "ARG" and not seen_from:
            reader.declare(rest)
        elif word == "FROM":
            seen_from = True
            raw, stage = _from_parts(rest)
            try:
                ref = _expand(raw, reader.known)
            except _Unset as e:
                raise ValueError(f"the build ARG {e} has no value in FROM {raw}") from e
            stages.append(source(ref))
            if stage:
                names[stage.lower()] = len(stages) - 1
        elif seen_from and word in ("COPY", "ADD", "RUN"):
            for via, value in _from_flags(word, rest):
                if "$" in value:
                    raise ValueError(f"{via} {value} uses a variable, which BuildKit does not expand there")
                stages[-1] |= source(value, by_index=word != "RUN")
    if not seen_from:
        raise ValueError("the Dockerfile has no FROM")
    if target is None:
        return stages[-1]
    if target.lower() not in names:
        raise ValueError(f"build.target {target} names no stage of the Dockerfile")
    return stages[names[target.lower()]]
