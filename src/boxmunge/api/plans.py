# SPDX-License-Identifier: Apache-2.0
"""Pinned admission plans. Resolution and revalidation require project lock.

A resolver must describe what the handler will actually execute. Actions
without that guarantee remain unavailable to plugins; supplying a generic
state hash must never be mistaken for pinning images or a release target.
"""
from __future__ import annotations

import hashlib
import traceback
from dataclasses import asdict
from pathlib import Path
from typing import Any

from boxmunge import fs_nofollow
from boxmunge.log import log_error
from boxmunge.name_clash import ToldError, reworded, told, worded_for_keys
from boxmunge.api.admission import canonical
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.paths import BoxPaths
from boxmunge.project_yaml import read_project_bytes

# Only actions with a resolver and a core that consumes its selected targets.
PLUGIN_READY = frozenset({
    "appearance.set", "sessions.end", "walls.create", "walls.extend", "walls.allow", "walls.link", "walls.end",
    "settings.set_offsite", "settings.clear_offsite", "settings.set_alerts", "settings.clear_alerts",
    "settings.set_alert_channel", "settings.clear_alert_channel",
    "project.pause", "project.backup", "project.unstage", "project.restore", "project.resume",
    "project.stage", "project.deploy", "project.promote", "project.rollback", "project.rescan", "app.action",
})


class PlanUnavailable(ToldError, ActionError):
    """The targets cannot be resolved. `reason` may be a Clash: `message` is
    worded for the caller, str() for whoever reads it."""

    def __init__(self, reason: str) -> None:
        super().__init__(ErrorCode.UNAVAILABLE, reworded(lambda word: (
            f"Cannot pin this action safely: {word(reason)}. Inspect the project and run "
            f"its command over SSH.")))
        self.message = told(self.problem)


def file_hash(path: Path, *, within: Path | None = None) -> str | None:
    try:
        body = read_project_bytes(path, within) if within is not None else fs_nofollow.read_bytes_nofollow(path)
    except FileNotFoundError:
        return None
    return hashlib.sha256(body).hexdigest()


def state_token(params: dict[str, Any], paths: BoxPaths) -> str:
    project = params.get("project")
    if project is None:
        return hashlib.sha256(b"no-project").hexdigest()
    directory = paths.project_dir(project)
    releases = paths.project_releases(project)
    # No legacy-stage. Hash authoritative lifecycle/install/slot/policy
    # records rather than last-check timestamps that change on each tick.
    files = {
        "live": releases / "live.json", "previous": releases / "previous.json",
        "install": releases / "install.json", "staged": releases / "staged" / "meta.json",
        "paused": paths.project_paused_state(project),
        "quarantine": paths.project_quarantine_state(project),
        "deploy": paths.project_deploy_state(project),
        "manifest": directory / "manifest.yml", "compose": directory / "compose.yml",
        "overlay": directory / "compose.boxmunge.yml", "caddy": directory / "caddy.override.conf",
        "users": paths.project_users_record(project),
        "app_binding": paths.state / "app-public-keys" / project / "binding.json",
        "ledger": paths.supply_chain_ledger(project),
        "decisions": paths.supply_chain_decisions(project),
        "host_decisions": paths.supply_chain_decisions(None),
        "image_pins": paths.project_image_pins(project),
        "staged_images": releases / "staged" / "image-digests.json",
    }
    state = {}
    for key, path in files.items():
        if key in {"manifest", "compose", "caddy"}:
            try:
                state[key] = hashlib.sha256(read_project_bytes(path, directory)).hexdigest()
            except FileNotFoundError:
                state[key] = None
        else:
            state[key] = file_hash(path)
    from boxmunge.commands.health_state import is_monitor_stopped
    state["monitor_stopped"] = is_monitor_stopped(project, paths)
    return hashlib.sha256(canonical(state).encode()).hexdigest()


def _resolve(name: str, params: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    targets: dict[str, Any] = {}
    if name in {"project.stage", "project.deploy"}:
        from boxmunge.api.release_plans import candidate
        targets = candidate(name, params, paths)
    elif name in {"project.promote", "project.rollback"}:
        from boxmunge.api import release_plans
        targets = (release_plans.promote if name == "project.promote" else release_plans.rollback)(params, paths)
    elif name == "project.resume":
        from boxmunge.resume_plan import images
        from boxmunge.release import live_ref
        targets = {"environment": "production", "ref": live_ref(paths, params["project"]),
                   "no_start": params.get("no_start", False),
                   "images": {} if params.get("no_start", False) else images(params["project"], paths)}
    elif name == "project.rescan":
        from boxmunge.commands.security_scan_inputs import identify, load_project_meta
        inventory = identify(paths, params["project"], load_project_meta(paths, params["project"]))
        targets = {"environment": "production", "inventory": asdict(inventory)}
    elif name == "project.restore":
        from boxmunge.snapshot_trust import TrustOptions, preview
        claim = preview(paths, params["project"], params.get("snapshot"), TrustOptions())
        if claim.statement is None:
            raise ActionError(ErrorCode.FORBIDDEN,
                              "Plugin restores require a signed snapshot; restore it over SSH.")
        targets = {"snapshot": claim.name, "statement": asdict(claim.statement)}
    return {"version": 1, "state": state_token(params, paths), "targets": targets}


def resolve(name: str, params: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    from boxmunge.docker_run import DockerError
    from boxmunge.fleet import PROJECT_INPUT_ERRORS
    from boxmunge.intake import IntakeError
    from boxmunge.source import SourceError
    from boxmunge.release_target import DeployRefused
    from boxmunge.commands.rollback import RollbackUnavailable
    try:
        return _resolve(name, params, paths)
    except ActionError:
        raise
    except (*PROJECT_INPUT_ERRORS, ValueError, DockerError, IntakeError, SourceError, DeployRefused, RollbackUnavailable) as exc:
        raise PlanUnavailable(exc.problem if isinstance(exc, ToldError) else str(exc)) from exc


def require_plan(name: str, *, resolver, project_key: bool = False) -> None:
    """Refuse an action whose exact targets cannot be pinned before it runs.
    A project key may already be on SSH, so it is sent to the box's owner."""
    if name not in PLUGIN_READY or resolver is None:
        reason = f"{name} has no complete pinned execution plan yet."
        raise ActionError(ErrorCode.UNAVAILABLE, (
            f"{reason} This API will not execute an unpinned project key's call. "
            f"Ask the box's owner to run it." if project_key else
            f"{reason} Run its command over SSH; this API will not execute an unpinned plugin call."))


def require_plugin_plan(name: str) -> None:
    require_plan(name, resolver=resolve)


def revalidate(name: str, params: dict[str, Any], paths: BoxPaths,
               plan: dict[str, Any], *, resolver=None) -> None:
    try:
        current = resolver(params, paths) if resolver else resolve(name, params, paths)
    except Exception as exc:
        with worded_for_keys():   # the entry is the project's, so its keys read it
            log_error("api-plans", f"{name} revalidation failed: {type(exc).__name__}: {exc}",
                      paths, project=params.get("project"),
                      detail={"traceback": traceback.format_exc()})
        raise ActionError(ErrorCode.STALE_APPROVAL,
                          "The approved target cannot be resolved now. Nothing was run. "
                          "Inspect the project and request a new approval.") from exc
    if canonical(current) != canonical(plan):
        log_error("api-plans", f"{name} revalidation refused (stale_approval): "
                  "project state or the approved target changed. Nothing was run. "
                  "Inspect the project and request a new approval.",
                  paths, project=params.get("project"))
        raise ActionError(ErrorCode.STALE_APPROVAL,
                          "Project state or the approved target changed. Nothing was run. "
                          "Inspect the project and request a new approval.")


def resolution_lock(params, paths):
    """Project plans share the project lock; session changes lock their store."""
    from contextlib import nullcontext
    from boxmunge.fileutil import project_lock
    return project_lock(params["project"], paths) if "project" in params else nullcontext()
