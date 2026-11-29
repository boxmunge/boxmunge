# SPDX-License-Identifier: Apache-2.0
"""The supply-chain settings an operator writes: the first-seen cooldown.

`security.cooldown_hours` is read from the project manifest (project-level
`security:` block) and from the host config; the project value wins.
0 turns the cooldown off. Past three days waiting costs more than it
protects (docs/on-server/SECURITY.md#cooldown).
"""
from __future__ import annotations

from typing import Any

from boxmunge.security_overlay import SecurityValidationError

COOLDOWN_DEFAULT_HOURS = 24
COOLDOWN_MAX_HOURS = 72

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


def validate_cooldown(block: dict[str, Any] | None, context: str) -> None:
    """Refuse a bad `cooldown_hours` in a security block."""
    if block is None or "cooldown_hours" not in block:
        return
    problem = cooldown_problem(block["cooldown_hours"])
    if problem is not None:
        raise SecurityValidationError(f"{context}: {problem}")


def cooldown_hours(manifest: dict[str, Any], config: dict[str, Any]) -> int:
    """The cooldown in force: the project's value, else the host's."""
    project = (manifest.get("security") or {}).get("cooldown_hours")
    if project is not None:
        return project
    return config["security"]["cooldown_hours"]
