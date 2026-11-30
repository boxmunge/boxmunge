# SPDX-License-Identifier: Apache-2.0
"""The supply-chain settings an operator writes: the first-seen cooldown
and the update stance.

`security.cooldown_hours` is read from the project manifest (project-level
`security:` block) and from the host config; the project value wins.
0 turns the cooldown off. Past three days waiting costs more than it
protects (docs/on-server/SECURITY.md#cooldown).

`security.update_stance` is project-only (the manifest's `security:`
block): `auto` (the default) lets the nightly apply what the cooldown
clears; `manual` holds every registry service and base (supply_chain.
stance), so a new digest waits for `supply-chain approve`.
"""
from __future__ import annotations

from typing import Any, Literal, get_args

COOLDOWN_DEFAULT_HOURS = 24
COOLDOWN_MAX_HOURS = 72

UpdateStance = Literal["auto", "manual"]
STANCES: tuple[str, ...] = get_args(UpdateStance)

OVER_MAX_REFUSAL = (
    f"security.cooldown_hours above {COOLDOWN_MAX_HOURS} is refused: past about "
    f"three days, waiting costs more than it protects (see SECURITY.md#cooldown)"
)


def cooldown_problem(value: Any) -> str | None:
    """Why `value` is not a valid cooldown_hours, or None when it is.

    bool is an int to Python and is refused first: `true` is not 1 hour."""
    if isinstance(value, bool) or not isinstance(value, int):
        return (f"security.cooldown_hours must be a whole number of hours from 0 to "
                f"{COOLDOWN_MAX_HOURS}, found {_kind(value)}")
    if value < 0:
        return (f"security.cooldown_hours must be a whole number of hours from 0 to "
                f"{COOLDOWN_MAX_HOURS}, found a negative number")
    if value > COOLDOWN_MAX_HOURS:
        return OVER_MAX_REFUSAL
    return None


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, float):
        return "a decimal number"
    if isinstance(value, str):
        return "a string"
    return f"a {type(value).__name__}"


def cooldown_hours(manifest: dict[str, Any], config: dict[str, Any]) -> int:
    """The cooldown in force: the project's value, else the host's.

    Expects an already-validated manifest and config (both are validated at load)."""
    project = (manifest.get("security") or {}).get("cooldown_hours")
    if project is not None:
        return project
    return config["security"]["cooldown_hours"]


def validate_stance(value: Any) -> str | None:
    """Why `value` is not a valid update_stance, or None when it is. Exact
    words only: `Manual` and `true` are refused, not guessed at."""
    if isinstance(value, str) and value in STANCES:
        return None
    found = repr(value) if isinstance(value, str) else "nothing" if value is None \
        else _kind(value)
    return f"security.update_stance must be auto or manual, found {found}"


def update_stance(manifest: dict[str, Any]) -> UpdateStance:
    """The project's stance; `auto` when its manifest sets none. Expects an
    already-validated manifest."""
    return (manifest.get("security") or {}).get("update_stance", "auto")
