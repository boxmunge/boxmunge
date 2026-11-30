# SPDX-License-Identifier: Apache-2.0
"""Container auto-update targets and their persisted per-target state.

Target discovery (Caddy plus every user project, unless its manifest sets
``container_updates.enabled: false``) and the state file each
target's run writes under ``state/container-updates/``. The update flow
itself lives in ``boxmunge.container_update``.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from boxmunge.container_update_dir import read_record, write_record
from boxmunge.fleet import PROJECT_INPUT_ERRORS, report_project_failure
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.project_inventory import Inventory, classify, damaged_detail
from boxmunge.supply_chain.caddy_digest import COMPOSE_FILES as CADDY_COMPOSE_FILES
from boxmunge.supply_chain.settings import UpdateStance, cooldown_hours, update_stance

if TYPE_CHECKING:
    from pathlib import Path
    from boxmunge.paths import BoxPaths


@dataclass
class UpdateTarget:
    """A single target for container update — Caddy or a user project."""
    name: str
    project_dir: "Path"
    compose_files: list[str]
    strategy: str
    has_backup: bool
    # security.cooldown_hours in force (supply_chain.settings): the host's, or
    # the manifest's when longer; Caddy's is the host's.
    cooldown_hours: int
    is_caddy: bool = False
    # security.update_stance (supply_chain.settings): the manifest's; Caddy,
    # not a project, is always auto.
    update_stance: UpdateStance = "auto"


def resolve_strategy(box: dict[str, Any], project: dict[str, Any] | None) -> str:
    """Resolve effective strategy: project override wins over box default."""
    if project and "strategy" in project:
        return project["strategy"]
    return box.get("strategy", "leave_broken")


def _build_caddy_target(paths: "BoxPaths", config: dict[str, Any]) -> UpdateTarget:
    box_cu = config.get("container_updates", {})
    return UpdateTarget(
        name="caddy",
        project_dir=paths.caddy,
        compose_files=list(CADDY_COMPOSE_FILES),
        strategy=resolve_strategy(box_cu, project=None),
        has_backup=False,
        cooldown_hours=cooldown_hours({}, config),
        is_caddy=True,
    )


def build_project_target(
    paths: "BoxPaths", config: dict[str, Any], project_dir: "Path"
) -> UpdateTarget | None:
    """Build a target for a user project, or None if it should be skipped."""
    manifest_path = project_dir / "manifest.yml"
    standing = classify(project_dir.name, paths)
    if standing is Inventory.DAMAGED:
        raise ManifestError(f"{project_dir.name}: {damaged_detail(project_dir.name)}")
    if standing is Inventory.AWAITING:
        return None
    manifest = load_manifest(manifest_path)

    box_cu = config.get("container_updates", {})
    proj_cu = manifest.get("container_updates", {})
    if proj_cu.get("enabled") is False:
        return None

    name = manifest.get("project", project_dir.name)
    compose_files = ["compose.yml"]
    override = paths.project_compose_override(name)
    if override.exists():
        compose_files.append("compose.boxmunge.yml")

    has_backup = bool(manifest.get("backup", {}).get("dump_command"))

    return UpdateTarget(
        name=name,
        project_dir=project_dir,
        compose_files=compose_files,
        strategy=resolve_strategy(box_cu, proj_cu),
        has_backup=has_backup,
        cooldown_hours=cooldown_hours(manifest, config),
        update_stance=update_stance(manifest),
    )


def build_targets(paths: "BoxPaths", config: dict[str, Any]) -> list[UpdateTarget]:
    """Build the ordered list of update targets: Caddy first, then projects.

    Returns an empty list if container_updates.enabled is False at the box level.
    """
    box_cu = config.get("container_updates", {})
    if not box_cu.get("enabled", True):
        return []

    targets: list[UpdateTarget] = [_build_caddy_target(paths, config)]

    if paths.projects.exists():
        for project_dir in sorted(paths.projects.iterdir()):
            if not project_dir.is_dir():
                continue
            try:
                target = build_project_target(paths, config, project_dir)
            except PROJECT_INPUT_ERRORS as e:
                # One broken or stranded project must not stop updates for
                # the rest of the fleet; it must not vanish silently either.
                report_project_failure("container-update", project_dir.name, e, paths)
                continue
            if target is not None:
                targets.append(target)

    return targets


class TargetStateError(ValueError):
    """A container-update target's state record cannot be read."""


def read_target_state(paths: "BoxPaths", name: str) -> dict[str, Any] | None:
    """The target's state record, or None when there is none. Raises
    TargetStateError, naming the file, when it cannot be read: a link, a
    FIFO or other non-regular file (refused, not followed), text that is
    not UTF-8, or corrupt JSON. container-update marks that target failed
    with the reason."""
    state_path = paths.container_update_target_state(name)
    try:
        text = read_record(paths, state_path.name)
        return None if text is None else json.loads(text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise TargetStateError(f"cannot read {state_path}: {e}. Remove it; the next "
                               f"container-update run records it again") from e


def write_target_state(paths: "BoxPaths", name: str, state: dict[str, Any]) -> None:
    """Write the state file for a target atomically, relative to the
    directory's descriptor (container_update_dir: deploy owns the directory,
    so it is never reached by path)."""
    write_record(paths, paths.container_update_target_state(name).name,
                 json.dumps(state, indent=2) + "\n")


def persist_result(paths: "BoxPaths", target: UpdateTarget, result: dict[str, Any]) -> None:
    """Update the per-target state file with this run's outcome.

    `current_digests` and `previous_digests` are approved digests
    ({service: sha256:...}, supply_chain.ledger), never display references.
    previous_digests moves only when a run changed what is approved; a
    no-change or failed run keeps the prior one.
    """
    existing = read_target_state(paths, target.name) or {}
    before, after = result["previous_digests"], result["current_digests"]
    changed = result["status"] == "succeeded" and before != after
    state = {
        "last_check": result["ts"],
        "last_change": result["ts"] if changed else existing.get("last_change"),
        "last_status": result["status"],
        "current_digests": after,
        "previous_digests": before if changed else existing.get("previous_digests", before),
        # The digest drift last pushed (container_update._push_drift); a run
        # that did not look keeps it.
        "drift": existing.get("drift", []) if result["drift"] is None else result["drift"],
    }
    write_target_state(paths, target.name, state)
