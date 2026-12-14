# SPDX-License-Identifier: Apache-2.0
"""Observe actions about the whole box: platform.info, status.get,
projects.list, health.get."""
from __future__ import annotations

from typing import Any

from boxmunge.api import API_VERSION
from boxmunge.api.actions._common import (
    AUTOFIXING_SCHEMA, NO_PARAMS, PROJECT_PARAM, existing_project, PATCHED_SCHEMA, SEVERITY, autofix_timestamps, severity_value,
)
from boxmunge.api.actions.supply_chain_views import TIER_COUNTS
from boxmunge.api.context import ActionContext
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
    })),
})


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


def _status_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    names = None
    if "project" in params:
        existing_project(ctx.paths, params["project"])
        names = (params["project"],)
    snapshot = collect_status(ctx.paths) if names is None else collect_status(ctx.paths, projects=names)
    return {"projects": [_status_row(row, ctx.paths) for row in snapshot.rows]}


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
    return ctx.host.health_report()


ACTIONS = (
    Action(
        name="platform.info", tier=Tier.OBSERVE,
        summary="Versions, hostname and API version of this box.",
        params=NO_PARAMS, result=PLATFORM_INFO, handler=_platform_info,
        cli="handshake", mcp=True,
    ),
    Action(
        name="status.get", tier=Tier.OBSERVE,
        summary="One dashboard row per project: lifecycle, health, last deploy, and "
                "whether autofix patched it or is patching it.",
        params=obj({"project": PROJECT_PARAM}, optional=("project",)), result=obj({"projects": arr(STATUS_ROW)}), handler=_status_get,
        cli="status", mcp=True,
    ),
    Action(
        name="projects.list", tier=Tier.OBSERVE,
        summary="Names of the projects registered on this box.",
        params=NO_PARAMS, result=obj({"projects": arr(STRING)}), handler=_projects_list,
        cli="project-list", mcp=True,
    ),
    Action(
        name="health.get", tier=Tier.OBSERVE,
        summary="Platform health checks: Docker, Caddy, backup key, host hardening.",
        params=NO_PARAMS, result=HEALTH_REPORT, handler=_health_get,
        cli="health", mcp=True,
    ),
)
