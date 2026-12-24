# SPDX-License-Identifier: Apache-2.0
"""Observe actions about the whole box: platform.info, status.get,
projects.list, health.get."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_BOX, SCOPE_FILTERED
from boxmunge.api import API_VERSION
from boxmunge.api.actions._common import (
    AUTOFIXING_SCHEMA, NO_PARAMS, PROJECT_PARAM, existing_project, PATCHED_SCHEMA, SEVERITY, autofix_timestamps, severity_value,
)
from boxmunge.api.actions.supply_chain_views import TIER_COUNTS
from boxmunge.api.context import ActionContext
from boxmunge.api.live_state.reads import LIVE_FIELDS, LIVE_OPTIONAL, cached_read
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.schema import (
    BOOLEAN, INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj,
)
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP, utc_timestamp
from boxmunge.commands.handshake_cmd import run_handshake
from boxmunge.commands.status import ROW_STATES, collect_status
from boxmunge.config import load_config
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import load_registered_projects
from boxmunge.state import StateError
from boxmunge.version import get_build_version

PLATFORM_INFO = obj({
    "api_version": STRING,
    "server_version": STRING,
    "build": STRING,
    "min_client_version": STRING,
    "schema_version": INTEGER,
    "hostname": STRING,
})

STATUS_ROW = obj({
    "project": STRING,
    # "plugin": an installed plugin's own project (the dashboard's, say); "project": everything else.
    "kind": enum("project", "plugin"),
    "status": enum(*ROW_STATES),
    "last_check": NULLABLE_TIMESTAMP,
    "deployed_at": NULLABLE_TIMESTAMP,
    "quarantine": nullable(obj({
        "cve_id": STRING, "severity": SEVERITY, "explanation": STRING,
        "quarantined_at": TIMESTAMP,
    })),
    # The project runs images autofix patched; a patch is in progress.
    "patched": nullable(PATCHED_SCHEMA),
    "autofixing": nullable(AUTOFIXING_SCHEMA),
    # Services by protection tier (as supply_chain.summary counts); null with
    # supply_chain_error naming the file when the supply-chain records or the
    # host config cannot be read, which changes nothing else in the row.
    "supply_chain": nullable(TIER_COUNTS),
    "supply_chain_error": NULLABLE_STRING,
    "error": NULLABLE_STRING,
})

HEALTH_REPORT = obj({
    "healthy": BOOLEAN,
    "exit_code": INTEGER,
    "checks": arr(obj({
        "name": STRING,
        "status": enum("ok", "warn", "error", "skip"),
        "detail": STRING,
        # From apid's live state: fast/slow (how often it runs) or root
        # (root's health record), and when this result was produced.
        "tier": enum("fast", "slow", "root"),
        "checked_at": NULLABLE_TIMESTAMP,
    }, optional=("tier", "checked_at"))),
    "access_requests_waiting": {**nullable(INTEGER), "description":
        "How many access requests wait for the owner; null when they cannot be read, and "
        "`sudo boxmunge-server access requests` says why."},
    **LIVE_FIELDS,
}, optional=LIVE_OPTIONAL)


def _platform_info(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    handshake = run_handshake()
    return {
        "api_version": API_VERSION,
        "server_version": handshake["server_version"],
        "build": get_build_version(),
        "min_client_version": handshake["min_client_version"],
        "schema_version": handshake["schema_version"],
        "hostname": load_config(ctx.paths, reads=("hostname",))["hostname"],
    }


def status_rows(paths: BoxPaths, projects: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
    """status.get's rows, computed now."""
    from boxmunge.domain_index import plugin_project
    snapshot = collect_status(paths) if projects is None else collect_status(paths, projects=projects)
    # A plugin's own project, by its manifest and registration; unreadable registrations leave it a plain project.
    return [{**_status_row(row, paths), "kind": "plugin" if plugin_project(paths, row["project"]) else "project"}
            for row in snapshot.rows]


def _status_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    project = params.get("project")
    if project is not None:
        existing_project(ctx.paths, project)
    live = cached_read(ctx.paths, "status")
    if live is None:
        return {"projects": status_rows(ctx.paths, None if project is None else (project,))}
    if project is not None:
        rows = [row for row in live["projects"] if row["project"] == project]
        # Registered since the last pass: this one row is read now.
        live["projects"] = rows or status_rows(ctx.paths, (project,))
    return live


def _status_row(row: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    """A dashboard row with every timestamp in the API's format. A stored
    timestamp that is not one costs only this row, like any unreadable
    state file."""
    name = row["project"]
    try:
        quarantine = row["quarantine"]
        return {
            "project": name,
            "status": row["state"],
            "last_check": utc_timestamp(
                row["last_check"], f"{paths.project_health_state(name)} last_check"),
            "deployed_at": utc_timestamp(
                row["deployed_at"], f"{paths.project_deploy_state(name)} deployed_at"),
            "quarantine": None if quarantine is None else {
                **quarantine,
                "severity": severity_value(quarantine["severity"]),
                "quarantined_at": utc_timestamp(
                    quarantine["quarantined_at"],
                    f"{paths.project_quarantine_state(name)} quarantined_at"),
            },
            "patched": autofix_timestamps(row["patched"], "since",
                                          str(paths.project_autofix_records(name))),
            "autofixing": autofix_timestamps(row["autofixing"], "started_at",
                                             str(paths.project_autofix_marker(name))),
            "supply_chain": row["supply_chain"],
            "supply_chain_error": row["supply_chain_error"],
            "error": row["error"],
        }
    except StateError as e:
        return {"project": name, "status": "error", "last_check": None, "deployed_at": None,
                "quarantine": None, "patched": None, "autofixing": None,
                "supply_chain": None, "supply_chain_error": None, "error": f"{name}: {e}"}


def _projects_list(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return {"projects": sorted(load_registered_projects(ctx.paths))}


def _health_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    live = cached_read(ctx.paths, "health", fresh=params.get("fresh", False))
    if live is not None:
        return live
    from boxmunge.access.requests import waiting_count
    return {**ctx.host.health_report(), "access_requests_waiting": waiting_count(ctx.paths)}


ACTIONS = (
    Action(
        name="platform.info", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Versions, hostname and API version of this box.",
        params=NO_PARAMS, result=PLATFORM_INFO, handler=_platform_info,
        cli="handshake", mcp=True,
    ),
    Action(
        name="status.get", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="One dashboard row per project: lifecycle, health, last deploy, and "
                "whether autofix patched it or is patching it.",
        params=obj({"project": PROJECT_PARAM}, optional=("project",)),
        result=obj({"projects": arr(STATUS_ROW), **LIVE_FIELDS}, optional=LIVE_OPTIONAL), handler=_status_get,
        cli="status", mcp=True,
    ),
    Action(
        name="projects.list", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Names of the projects registered on this box.",
        params=NO_PARAMS, result=obj({"projects": arr(STRING)}), handler=_projects_list,
        cli="project-list", mcp=True,
    ),
    Action(
        name="health.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="Platform health checks: Docker, Caddy, backup key, host hardening.",
        params=obj({"fresh": {**BOOLEAN, "description": "Run every check now instead of answering "
                                                    "from apid's live state (slower)."}},
                   optional=("fresh",)),
        result=HEALTH_REPORT, handler=_health_get,
        cli="health", mcp=True,
    ),
)
