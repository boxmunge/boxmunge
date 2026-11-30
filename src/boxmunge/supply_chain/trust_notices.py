# SPDX-License-Identifier: Apache-2.0
"""The project trust and untrust events the operator has not been told yet.

A project trust lets a publisher's signed digests skip the cooldown, and an
agent may make one, so the operator hears of every one in the next nightly
push. Each `supply-chain trust <project>` and `untrust <project>` appends an
event to `state/supply-chain/notices/<project>.json` inside the same
decision transaction (decisions.update_decisions' `change`, under the
project's decision lock): no trust is recorded without its event, and an
untrust does not erase what was told or still to be told. A trust then
untrust before the night is reported as both lines.

The nightly run (root) reads every project's events through fs_nofollow
(pending), sends them, and once the push was delivered removes exactly
the events it carried (mark_sent, under each project's decision lock), by
decision id and kind. Nothing here is a watermark of times, so a trust
that lands while the push is being sent is told the next night. Removing
a project keeps its events: what an agent did is told even then.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Literal

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none, unlink_nofollow
from boxmunge.state import StateError
from boxmunge.supply_chain.decisions import Decision, text_problem
from boxmunge.supply_chain.locks import write_lock
from boxmunge.supply_chain.timestamps import parse_z, to_z

if TYPE_CHECKING:
    from datetime import datetime

    from boxmunge.paths import BoxPaths

NOTICES_VERSION = 1
ATTESTATION_SHOWN = 300
Event = Literal["trust", "untrust"]
_FIELDS = ("event", "decision_id", "project", "actor", "name", "issuer", "subject_regexp",
           "match_prefix", "source_repository", "attestation", "at")


@dataclass(frozen=True)
class Notice:
    event: Event
    decision_id: str
    project: str
    actor: str          # who trusted, or who untrusted
    name: str
    issuer: str
    subject_regexp: str
    match_prefix: str   # the repositories the trust vouches for
    source_repository: str | None   # the GitHub repository that signs, if named
    attestation: str
    at: str             # ISO Z

    def __post_init__(self) -> None:
        if self.event not in ("trust", "untrust"):
            raise ValueError(f"notice event {self.event!r} is not trust or untrust")
        for field in _FIELDS[1:]:
            if field == "source_repository" and self.source_repository is None:
                continue
            problem = text_problem(field, getattr(self, field))
            if problem is not None:
                raise ValueError(problem)
        parse_z(self.at, "notice at")

    @property
    def key(self) -> tuple[str, str]:
        return self.decision_id, self.event

    def line(self) -> str:
        signer = f"{self.name} ({self.issuer}, {self.subject_regexp}" + (
            "" if self.source_repository is None
            else f", repository {self.source_repository}") + ")"
        if self.event == "untrust":
            return (f"{self.actor} untrusted publisher {signer} for {self.project}'s images "
                    f"under {self.match_prefix}, decision {self.decision_id}")
        because = self.attestation.strip()
        if len(because) > ATTESTATION_SHOWN:
            because = because[:ATTESTATION_SHOWN] + "..."
        return (f"{self.actor} trusted publisher {signer} for {self.project}'s images under "
                f"{self.match_prefix} because: {because}. "
                f"Undo: boxmunge supply-chain untrust {self.project} {self.decision_id}")


def notice(event: Event, decision: Decision, actor: str, at: datetime) -> Notice:
    """The event for a project trust `decision`, made or removed by `actor`."""
    assert decision.identity is not None and decision.project is not None
    assert decision.name is not None and decision.attestation is not None
    return Notice(event, decision.id, decision.project, actor, decision.name,
                  decision.identity.issuer, decision.identity.subject_regexp,
                  decision.identity.match_prefix, decision.identity.source_repository,
                  decision.attestation, to_z(at))


def _read(paths: BoxPaths, project: str) -> tuple[Notice, ...]:
    path = paths.supply_chain_notices(project)
    try:
        text = read_text_nofollow_or_none(path)
        if text is None:
            return ()
        doc = json.loads(text)
        if not isinstance(doc, dict) or set(doc) != {"version", "notices"} \
                or doc["version"] != NOTICES_VERSION or not isinstance(doc["notices"], list):
            raise ValueError(f'expected {{"version": {NOTICES_VERSION}, "notices": [...]}}')
        found = []
        for entry in doc["notices"]:
            if not isinstance(entry, dict) or set(entry) != set(_FIELDS):
                raise ValueError(f"each notice is exactly {{{', '.join(_FIELDS)}}}")
            found.append(Notice(**entry))
        return tuple(found)
    except (OSError, UnicodeDecodeError, ValueError, TypeError) as e:
        raise StateError(f"{path} is not a trust-notice record: {e}") from e


def _write(paths: BoxPaths, project: str, notices: tuple[Notice, ...]) -> None:
    doc = {"version": NOTICES_VERSION, "notices": [asdict(n) for n in notices]}
    atomic_write_text(paths.supply_chain_notices(project), json.dumps(doc, indent=1) + "\n",
                      0o640, refuse_link=True)


def append(paths: BoxPaths, project: str, event: Notice) -> None:
    """Add `event` to the project's untold events. The caller holds the
    project's decision lock (inside update_decisions' change)."""
    _write(paths, project, (*_read(paths, project), event))


def pending(paths: BoxPaths) -> tuple[Notice, ...]:
    """Every project's untold events, oldest first. Raises StateError for a
    record that cannot be read."""
    folder = paths.supply_chain_dir / "notices"
    if not folder.is_dir():
        return ()
    found: list[Notice] = []
    for path in sorted(folder.glob("*.json")):
        if path.name.startswith("."):
            continue
        try:
            found += _read(paths, path.stem)
        except ValueError as e:   # a file whose name is no project name
            raise StateError(f"{path}: {e}") from e
    return tuple(sorted(found, key=lambda n: n.at))


def mark_sent(paths: BoxPaths, sent: tuple[Notice, ...]) -> None:
    """Remove the events a delivered push carried, by decision id and kind."""
    for project in sorted({n.project for n in sent}):
        keys = {n.key for n in sent if n.project == project}
        with write_lock(paths.supply_chain_govern(project)):
            left = tuple(n for n in _read(paths, project) if n.key not in keys)
            if left:
                _write(paths, project, left)
            else:
                unlink_nofollow(paths.supply_chain_notices(project), missing_ok=True)
