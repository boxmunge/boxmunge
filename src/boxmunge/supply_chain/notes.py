# SPDX-License-Identifier: Apache-2.0
"""What the cooldown is holding for a project, for the quarantine alert.

A quarantined project gets no unattended change: container-update leaves
it alone. So a newer digest of one of its registry services (possibly the
fix) waits for the operator's `skip-cooldown`, then `security resume`.
That holds both while it soaks and after its cooldown has cleared:
skip-cooldown without a service takes them all. cooldown_notes names each
such digest and when its cooldown clears, or cleared. It
reads the ledger, the decisions and the settings, so the alert formatter
stays pure.

A service is left out when skip-cooldown would refuse it: it is held (a
pin, or the manual update stance), the compose file names its digest, it
is not yet identified, or container updates or the cooldown are off for
the project.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from boxmunge.config import load_config
from boxmunge.container_update_targets import build_project_target
from boxmunge.supply_chain.cooldown import candidates, clears_at
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.stance import held

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


@dataclass(frozen=True)
class CooldownNote:
    """`service`'s newer `digest` clears its cooldown at `clears_at` (UTC);
    `cleared`: that time has passed."""

    service: str
    digest: str
    clears_at: datetime
    cleared: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _config(paths: BoxPaths) -> dict[str, Any]:
    return load_config(paths, reads=("container_updates", "security"))


def cooldown_notes(paths: BoxPaths, project: str) -> tuple[CooldownNote, ...]:
    """One note per registry service with a newer digest the cooldown is
    holding, or has held, by service. Raises StateError, ManifestError or
    ConfigError (naming the file) when a record cannot be read."""
    target = build_project_target(paths, _config(paths), paths.project_dir(project))
    if target is None or target.cooldown_hours == 0:
        return ()
    holds = held(paths, project, target.update_stance)
    now = _now()
    notes = []
    for service, entry in sorted(read_ledger(paths, project).services.items()):
        if service in holds or entry.approved is None or entry.approved.how == "compose":
            continue
        newest = max(candidates(entry), key=lambda s: s.first_seen, default=None)
        if newest is not None:
            when = clears_at(newest, target.cooldown_hours)
            notes.append(CooldownNote(service, newest.digest, when, now >= when))
    return tuple(notes)
