# SPDX-License-Identifier: Apache-2.0
"""What a pruner asks before it removes anything: is this source held?

The stable interface for every consumer that deletes by age, today the log
retention run (log_bounds) and later the json-file log scrubber (containers,
caddy) and off-site expiry (offsite):

    is_held(source, project=None, *, paths=None) -> Hold | None
        The open hold that keeps `source`, earliest started first: a box hold
        on the source, or, when `project` is given, a hold for that project.
        project=None asks about the source box-wide, so only box holds answer.
    held_projects(source, *, paths=None) -> frozenset[str]
        The projects a project hold keeps `source` for. A box hold on the
        source is not among them: check is_held(source) first.
    HoldSet.load(paths)
        One reading of the record for a whole run, so every decision in a
        run sees the same holds; .holding(source, project) gives all of them.

Root only: a caller that is not root gets PermissionError. When the record
cannot be read or trusted these raise HoldStateError, and the caller must
then delete nothing (and say so), never carry on as if nothing were held.
`source` must be one of model.SOURCES (ValueError otherwise: a caller's bug).
"""
from __future__ import annotations

from dataclasses import dataclass

from boxmunge.holds.model import SOURCES, Hold, check_project
from boxmunge.holds.store import HoldStateError, load
from boxmunge.paths import BoxPaths

__all__ = ["Hold", "HoldSet", "HoldStateError", "held_projects", "is_held"]


def _source(source: str) -> str:
    if source not in SOURCES:
        raise ValueError(f"{source!r} is not a hold source ({', '.join(SOURCES)})")
    return source


@dataclass(frozen=True)
class HoldSet:
    holds: tuple[Hold, ...]          # open holds only, earliest started first

    @classmethod
    def load(cls, paths: BoxPaths) -> "HoldSet":
        return cls(tuple(sorted((h for h in load(paths) if h.open),
                                key=lambda h: (h.started_at, h.id))))

    def holding(self, source: str, project: str | None = None) -> tuple[Hold, ...]:
        _source(source)
        if project is not None:
            check_project(project)
        return tuple(h for h in self.holds if h.covers(source, project))

    def projects(self, source: str) -> frozenset[str]:
        _source(source)
        return frozenset(h.project for h in self.holds
                         if h.project is not None and h.covers(source, h.project))


def is_held(source: str, project: str | None = None, *,
            paths: BoxPaths | None = None) -> Hold | None:
    found = HoldSet.load(paths or BoxPaths()).holding(source, project)
    return found[0] if found else None


def held_projects(source: str, *, paths: BoxPaths | None = None) -> frozenset[str]:
    return HoldSet.load(paths or BoxPaths()).projects(source)
