# SPDX-License-Identifier: Apache-2.0
"""The supply-chain settings an operator writes: the first-seen cooldown
and the update stance.

`security.cooldown_hours` is read from the host config and from the
project manifest (project-level `security:` block). A project may only
lengthen the cooldown: the longer of the two applies. Shortening it, or
turning it off with 0, is the operator's, in the host config; a deploy
refuses a manifest value below the host's (cooldown_floor_refusal), and
one already installed is ignored, with a warning in the views. Past three days waiting costs more than it
protects (docs/on-server/SECURITY.md#cooldown).

`security.update_stance` is project-only (the manifest's `security:`
block): `auto` (the default) lets the nightly apply what the cooldown
clears; `manual` holds every registry service and base
(supply_chain.stance), so a new digest waits for `supply-chain approve`.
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
    """The cooldown in force: the host's, or the project's when it is longer.

    Expects an already-validated manifest and config (both are validated at load)."""
    host = config["security"]["cooldown_hours"]
    project = (manifest.get("security") or {}).get("cooldown_hours")
    return host if project is None else max(project, host)


def _below_host(manifest: dict[str, Any], config: dict[str, Any]) -> tuple[int, int] | None:
    """(the project's value, the host's) when the manifest sets a shorter cooldown."""
    project = (manifest.get("security") or {}).get("cooldown_hours")
    host = config["security"]["cooldown_hours"]
    return None if project is None or project >= host else (project, host)


def cooldown_floor_refusal(manifest: dict[str, Any], config: dict[str, Any],
                           config_file: object) -> str | None:
    """Why a release's manifest is refused for lowering the host's cooldown, or None."""
    below = _below_host(manifest, config)
    if below is None:
        return None
    project, host = below
    return (f"security.cooldown_hours: {project} in the manifest is below this box's {host} "
            f"(security.cooldown_hours in {config_file}). A project may only lengthen the "
            f"cooldown: remove the setting or make it {host} or more. To shorten the cooldown, "
            f"lower it in {config_file} (the operator) instead")


def ignored_cooldown_warning(manifest: dict[str, Any], config: dict[str, Any],
                             config_file: object) -> str | None:
    """The warning for an installed manifest whose cooldown is below the host's, or None."""
    below = _below_host(manifest, config)
    if below is None:
        return None
    project, host = below
    return (f"security.cooldown_hours: {project} in its installed manifest is ignored: it is "
            f"below this box's {host} ({config_file}) and a project may only lengthen the "
            f"cooldown, so {host}h applies. Remove it from the manifest (the next deploy "
            f"refuses it), or ask the operator to lower the host value")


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
