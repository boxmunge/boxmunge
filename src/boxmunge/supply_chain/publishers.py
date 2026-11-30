# SPDX-License-Identifier: Apache-2.0
"""Which signing identities may vouch for a repository.

Three sources, unioned in this order: the baseline boxmunge ships
(`publisher-baseline.yml`, package data, parsed strictly on first use and
cached; a missing or malformed file raises ValueError, which a caller
reports as an ERROR line), the host's `trust` decisions, and the
project's own `trust` decisions (supply_chain.decisions). A publisher
applies to a repository when its identity's `match_prefix` covers it.

A baseline entry is named in the file. A trust decision has no name of its
own, so its publisher is named by the `match_prefix` it trusts, and carries
the decision id that one `untrust` removes.
"""
from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import files
from typing import TYPE_CHECKING, Literal

import yaml

from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.verify import Identity, check_repository

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

BASELINE_FILE = "publisher-baseline.yml"
_ENTRY_FIELDS = frozenset({"name", "issuer", "subject_regexp", "match_prefix"})

Source = Literal["baseline", "host", "project"]


@dataclass(frozen=True)
class Publisher:
    name: str
    identity: Identity
    source: Source
    decision_id: str | None


def parse_baseline(text: str) -> tuple[Publisher, ...]:
    """The publishers in a baseline file's text. Raises ValueError naming
    what is wrong: anything other than exactly `publishers: [entries]`, an
    entry other than exactly {name, issuer, subject_regexp, match_prefix},
    an identity verify.Identity refuses, or a name used twice."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or set(doc) != {"publishers"}:
        raise ValueError("a publisher baseline is exactly {publishers: [...]}")
    if not isinstance(doc["publishers"], list):
        raise ValueError("publishers must be a list")
    found: list[Publisher] = []
    for entry in doc["publishers"]:
        if not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS:
            raise ValueError(f"each publisher is exactly {{{', '.join(sorted(_ENTRY_FIELDS))}}}, "
                             f"got {entry!r}")
        name = entry["name"]
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"publisher name {name!r} is not a non-blank string")
        if any(p.name == name for p in found):
            raise ValueError(f"publisher {name!r} is listed twice")
        identity = Identity(entry["issuer"], entry["subject_regexp"], entry["match_prefix"])
        found.append(Publisher(name, identity, "baseline", None))
    return tuple(found)


def _load_baseline() -> tuple[Publisher, ...]:
    resource = files("boxmunge.supply_chain").joinpath(BASELINE_FILE)
    try:
        return parse_baseline(resource.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, yaml.YAMLError) as e:
        raise ValueError(f"the shipped publisher baseline {BASELINE_FILE} is missing or "
                         f"malformed: {e}. Reinstall boxmunge") from e


_baseline: tuple[Publisher, ...] | None = None


def baseline() -> tuple[Publisher, ...]:
    """The shipped baseline, parsed strictly on first use and then cached.
    Raises ValueError, every time until it loads, for a missing or
    malformed file."""
    global _baseline
    if _baseline is None:
        _baseline = _load_baseline()
    return _baseline


def _trusted(paths: BoxPaths, project: str | None) -> tuple[Publisher, ...]:
    source: Source = "host" if project is None else "project"
    return tuple(Publisher(d.identity.match_prefix, d.identity, source, d.id)
                 for d in read_decisions(paths, project)
                 if d.kind == "trust" and d.identity is not None)


def publishers_for(paths: BoxPaths, project: str, repository: str) -> tuple[Publisher, ...]:
    """The publishers whose identity covers canonical `repository` for
    `project`: baseline, then host trust, then that project's trust. Raises
    ValueError for a project that is not a string, a repository that is not
    canonical, or a missing or malformed baseline, and StateError (from
    supply_chain.decisions) for a decisions file that cannot be used."""
    if not isinstance(project, str):
        raise ValueError(f"cannot look up publishers for project {project!r}: not a name")
    check_repository(repository, "cannot look up publishers for")
    candidates = (*baseline(), *_trusted(paths, None), *_trusted(paths, project))
    return tuple(p for p in candidates if p.identity.covers(repository))
