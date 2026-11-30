# SPDX-License-Identifier: Apache-2.0
"""Which of a project's services are held: a new digest waits for
`supply-chain approve` instead of the nightly applying it.

A service is held when it is pinned (decisions.pinned_services), and every
registry service and every build service's bases are held when the
project's `security.update_stance` is `manual` (supply_chain.settings).
`why` names the hold: `pinned` (a pin names its own decision, so it wins)
or `manual update stance`.

The gate (gate.plan_target and the base rebuild's plan_bases), approve
(decide) and the tiers (views) all ask the same Held, so the three cannot
disagree. Caddy is not a project and is never held (NOT_HELD).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge.supply_chain.decisions import pinned_services
from boxmunge.supply_chain.settings import STANCES, UpdateStance

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

PINNED = "pinned"
MANUAL = "manual update stance"


@dataclass(frozen=True)
class Held:
    """The project's holds: its stance, and the services it pinned."""

    manual: bool
    pinned: frozenset[str]

    def why(self, service: str) -> str | None:
        """Why `service` (a registry service, or a build service for its
        bases) is held, or None when the nightly may apply to it."""
        if service in self.pinned:
            return PINNED
        if self.manual:
            return MANUAL
        return None

    def __contains__(self, service: object) -> bool:
        return isinstance(service, str) and self.why(service) is not None


NOT_HELD = Held(manual=False, pinned=frozenset())


def held(paths: BoxPaths, project: str, stance: UpdateStance) -> Held:
    """The holds of `project` under `stance` (settings.update_stance of its
    manifest). Raises StateError when its decisions cannot be read."""
    if stance not in STANCES:
        raise ValueError(f"update stance {stance!r} is not one of {', '.join(STANCES)}")
    return Held(manual=stance == "manual", pinned=pinned_services(paths, project))
