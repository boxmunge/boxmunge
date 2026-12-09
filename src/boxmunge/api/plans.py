# SPDX-License-Identifier: Apache-2.0
"""Pinned admission plans. Resolution and revalidation require project lock.

A resolver must describe what the handler will actually execute. Actions
without that guarantee remain unavailable to plugins; supplying a generic
state hash must never be mistaken for pinning images or a release target.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict
from pathlib import Path
from typing import Any

from boxmunge import fs_nofollow
from boxmunge.api.admission import canonical
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.paths import BoxPaths
from boxmunge.project_yaml import read_project_bytes
from boxmunge.snapshot_trust import TrustOptions, preview

# These have no mutable image/release selection. Restore pins a signed
# snapshot explicitly. The remaining operate resolvers require execution
# plumbing to the existing supply-chain Recorded path before activation.
PLUGIN_READY = frozenset({"project.pause", "project.backup", "project.unstage", "project.restore", "app.action"})


def file_hash(path: Path) -> str | None:
    try:
        body = fs_nofollow.read_bytes_nofollow(path)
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
    state["monitor_stopped"] = is_monitor_stopped(project, paths)
    return hashlib.sha256(canonical(state).encode()).hexdigest()


def resolve(name: str, params: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    targets: dict[str, Any] = {}
    if name == "project.restore":
        claim = preview(paths, params["project"], params.get("snapshot"), TrustOptions())
        if claim.statement is None:
            raise ActionError(ErrorCode.FORBIDDEN,
                              "Plugin restores require a signed snapshot; restore it over SSH.")
        targets = {"snapshot": claim.name, "statement": asdict(claim.statement)}
    return {"version": 1, "state": state_token(params, paths), "targets": targets}


def require_plugin_plan(name: str) -> None:
    if name not in PLUGIN_READY:
        raise ActionError(ErrorCode.UNAVAILABLE,
                          f"{name} has no complete pinned execution plan yet. Run its command "
                          "over SSH; this API will not execute an unpinned plugin call.")


def revalidate(name: str, params: dict[str, Any], paths: BoxPaths,
               plan: dict[str, Any], *, resolver=None) -> None:
    try:
        current = resolver(params, paths) if resolver else resolve(name, params, paths)
    except Exception as exc:
        raise ActionError(ErrorCode.STALE_APPROVAL,
                          "The approved target cannot be resolved now. Nothing was run. "
                          "Inspect the project and request a new approval.") from exc
    if canonical(current) != canonical(plan):
        raise ActionError(ErrorCode.STALE_APPROVAL,
                          "Project state or the approved target changed. Nothing was run. "
                          "Inspect the project and request a new approval.")
