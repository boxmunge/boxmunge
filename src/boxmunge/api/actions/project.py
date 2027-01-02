# SPDX-License-Identifier: Apache-2.0
"""Observe actions about one project: project.get, project.health, inbox.list."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_FILTERED, SCOPE_PROJECT
from boxmunge.api.actions._common import (
    AUTOFIXING_SCHEMA, PATCH_RECORD_SCHEMA, PROJECT_PARAM, QUARANTINE_SCHEMA, autofix_view,
    deployed_project, project_not_found, project_path, quarantine_view,
)
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.risk import Risk
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import (
    BOOLEAN, INTEGER, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj,
)
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP, utc_timestamp
from boxmunge.backup_source import backup_available
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.commands.inbox_cmd import collect_inbox
from boxmunge.commands.status import HEALTH_STATES
from boxmunge.cve.autofix_record import read_autofixing, read_records
from boxmunge.cve.quarantine import read_quarantine_state
from boxmunge.deploy_meta import OUTCOMES, view as release_meta_view
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.git_target import recorded_target
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.pause import read_paused_state
from boxmunge.project_registry import is_registered
from boxmunge.paths import BoxPaths
from boxmunge.release_txn import ABANDON_PHASES, PHASES, SOURCES, load_txn
from boxmunge.staged_release import STATES as STAGING_STATES, SlotError, load_slot
from boxmunge.state import StateError, read_state

LIFECYCLES = ("registered", "pre_registered", "staged", "quarantined", "paused", "monitor_stopped",
              "running")

INSTALL_VIEW = nullable(obj({"id": STRING, "source": enum(*SOURCES), "ref": STRING,
                             "phase": enum(*PHASES, *ABANDON_PHASES)}))

# How a release came to run (deploy_meta): null for a release recorded before this existed.
RELEASE_META = obj({
    "by": NULLABLE_STRING,          # the principal that asked; null when not attributed
    "via": STRING,                  # deploy, promote, rollback, ...
    "outcome": enum(*OUTCOMES),
    "duration_s": NULLABLE_INTEGER,
    "change": NULLABLE_STRING,      # commit subject (git projects)
    "commit": NULLABLE_STRING,      # full commit SHA (git projects)
})

PROJECT_VIEW = obj({
    "project": STRING,
    # The deployed manifest's backup label; null when unavailable.
    "backup_type": NULLABLE_STRING,
    # Whether the backup action accepts the backup configuration.
    "backup_available": BOOLEAN,
    # The manifest's repository path (manifest.yml unless registered with
    # another); null for a project that is not a git project.
    "git_manifest": NULLABLE_STRING,
    "lifecycle": enum(*LIFECYCLES),
    "health": obj({
        "status": enum(*HEALTH_STATES),
        "last_check": NULLABLE_TIMESTAMP,
        "consecutive_failures": NULLABLE_INTEGER,
        "failure_reason": NULLABLE_STRING,
    }),
    "deploy": obj({
        "current_ref": NULLABLE_STRING,
        "deployed_at": NULLABLE_TIMESTAMP,
        "meta": nullable(RELEASE_META),
        "history": arr(obj({
            "ref": STRING, "deployed_at": NULLABLE_TIMESTAMP, "snapshot": NULLABLE_STRING,
            "meta": nullable(RELEASE_META),
        })),
    }),
    "staging": obj({"active": BOOLEAN, "id": NULLABLE_STRING, "ref": NULLABLE_STRING,
                    "state": nullable(enum(*STAGING_STATES))}),
    "paused": nullable(obj({"paused_at": TIMESTAMP, "reason": NULLABLE_STRING})),
    "quarantine": nullable(QUARANTINE_SCHEMA),
    "install": INSTALL_VIEW,
    # Every patch autofix applied to the running release, and one in progress.
    "patches": arr(PATCH_RECORD_SCHEMA),
    "autofixing": nullable(AUTOFIXING_SCHEMA),
})

CHECK_RESULT = obj({
    "project": STRING,
    "exit_code": INTEGER,
    "status": enum("ok", "warning", "critical", "unknown"),
    "smoke": obj({"status": enum("ok", "warning", "critical"), "message": STRING}),
    "admin": obj({"status": enum("ok", "warning"), "message": STRING}),
}, optional=("smoke", "admin"))

BUNDLE = obj({"name": STRING, "project": STRING, "size": INTEGER, "mtime": TIMESTAMP})


def _install_view(paths: BoxPaths, name: str) -> dict[str, Any] | None:
    try:
        txn = load_txn(paths, name)
    except ReleaseStateError as e:
        raise StateError(f"The install record of {name} is unreadable: {e}") from e
    return None if txn is None else {"id": txn.id, "source": txn.source, "ref": txn.ref,
                                     "phase": txn.phase}


def _project_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    paths = ctx.paths
    project_dir = project_path(paths, name)
    has_dir = project_dir.is_dir()
    if not has_dir and not is_registered(name, paths):
        raise project_not_found(name)
    deployed = has_dir and (project_dir / "manifest.yml").exists()
    deploy = read_state(paths.project_deploy_state(name))
    health = read_state(paths.project_health_state(name))
    try:
        slot = load_slot(paths, name)
    except SlotError as e:
        raise StateError(f"The staged release of {name} is unreadable: {e}") from e
    paused = read_paused_state(name, paths)
    if paused is not None and not isinstance(paused.get("paused_at"), str):
        raise StateError(f"Paused state {paths.project_paused_state(name)} has no paused_at "
                         f"timestamp; resume the project or rewrite the file.")
    quarantine = read_quarantine_state(name, paths)
    health_status = health.get("status", "unknown")
    if health_status not in HEALTH_STATES:
        raise StateError(f"Health state {paths.project_health_state(name)} has the status "
                         f"{health_status!r}; boxmunge writes one of {', '.join(HEALTH_STATES)}")
    deploy_file = paths.project_deploy_state(name)
    backup_type = None
    if deployed:
        try:
            backup_type = (load_manifest(paths.project_manifest(name)).get("backup") or {}).get("type", "none")
        except ManifestError:
            pass
    return {
        "project": name,
        "backup_type": backup_type,
        "backup_available": backup_available(paths, name),
        "git_manifest": (recorded_target(paths, name).manifest
                         if (project_dir / "repo").is_dir() else None),
        "lifecycle": _lifecycle(name, paths, has_dir=has_dir, deployed=deployed,
                                staged=slot is not None, paused=paused is not None,
                                quarantined=quarantine is not None),
        "health": {
            "status": health_status,
            "last_check": utc_timestamp(health.get("last_check"),
                                        f"{paths.project_health_state(name)} last_check"),
            "consecutive_failures": health.get("consecutive_failures"),
            "failure_reason": health.get("failure_reason") or None,
        },
        "deploy": {
            "current_ref": deploy.get("current_ref"),
            "deployed_at": utc_timestamp(deploy.get("deployed_at"), f"{deploy_file} deployed_at"),
            "meta": release_meta_view(deploy.get("meta")),
            "history": [
                {"ref": entry["ref"],
                 "deployed_at": utc_timestamp(entry.get("deployed_at") or None,
                                              f"{deploy_file} history deployed_at"),
                 "snapshot": entry.get("snapshot") or None,
                 "meta": release_meta_view(entry.get("meta"))}
                for entry in deploy.get("history", [])
            ],
        },
        "staging": {"active": slot is not None, "id": slot.id if slot else None,
                    "ref": slot.ref if slot else None, "state": slot.state if slot else None},
        "paused": None if paused is None else {
            "paused_at": utc_timestamp(paused["paused_at"],
                                       f"{paths.project_paused_state(name)} paused_at"),
            "reason": paused.get("reason")},
        "quarantine": None if quarantine is None else quarantine_view(
            quarantine, paths.project_quarantine_state(name)),
        "install": _install_view(paths, name),
        **autofix_view(paths, name, read_records(paths, name), read_autofixing(paths, name)),
    }


def _lifecycle(name: str, paths: BoxPaths, *, has_dir: bool, deployed: bool, staged: bool,
               paused: bool, quarantined: bool) -> str:
    """Quarantine wins over pause, as in lifecycle.is_blocked. "registered"
    is a name project-add recorded before any directory exists;
    "pre_registered" has a directory (secrets set) but no manifest yet;
    "staged" has no manifest but a staged release (status.get says the same)."""
    if not has_dir:
        return "registered"
    if not deployed:
        return "staged" if staged else "pre_registered"
    if quarantined:
        return "quarantined"
    if paused:
        return "paused"
    if is_monitor_stopped(name, paths):
        return "monitor_stopped"
    return "running"


def _project_health(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    deployed_project(ctx.paths, name)
    report = ctx.host.project_check(name)
    if "error" in report:
        raise ActionError(ErrorCode.FAILED, report["error"])
    return report


def _inbox_list(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return {"bundles": collect_inbox(ctx.paths, params.get("project"))}


ACTIONS = (
    Action(
        name="project.get", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="One project: lifecycle state, health, deploy history, staging, "
                "pause, quarantine, autofix patches and, for a git project, its manifest path.",
        params=obj({"project": PROJECT_PARAM}), result=PROJECT_VIEW,
        handler=_project_get, mcp=True,
    ),
    Action(
        name="project.health", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="Run the project's smoke checks now and report the worst result.",
        params=obj({"project": PROJECT_PARAM}), result=CHECK_RESULT,
        handler=_project_health, cli="check", mcp=True, risk=Risk.LOW,
    ),
    Action(
        name="inbox.list", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Bundles uploaded to the inbox and not yet deployed, newest first.",
        params=obj({"project": PROJECT_PARAM}, optional=("project",)),
        result=obj({"bundles": arr(BUNDLE)}), handler=_inbox_list,
        cli="inbox", mcp=True,
    ),
)
