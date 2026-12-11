# SPDX-License-Identifier: Apache-2.0
"""Runtime actions on a project, each a job over the core its CLI command
runs: project.pause, project.resume, project.backup and project.restore
(operate), and project.recover and project.abandon_install (govern).

recover restarts a build the health monitor stopped, and abandon_install
puts back the code of an open install: both are ways out the operator
takes after looking at why, so they are whole govern actions no agent
may run. The flags that skip a safety snapshot or resume's security
checks carry x-tier govern (_operate), as do restore's allow_unsigned and
trust_key, which accept a snapshot this box's signature checks would refuse.

The backup action does not end upgrade probation: only the operator's
interactive `backup` does, as it is the operator looking at the box.
"""
from __future__ import annotations

from typing import Any

from boxmunge.api.actions._operate import PROJECT, non_blank, operate_job, run_core
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.backup import BackupKind
from boxmunge.api.registry import Action, Handler
from boxmunge.api.schema import BOOLEAN, STRING, obj
from boxmunge.commands.backup_cmd import snapshot_locked
from boxmunge.commands.install_abandon import abandon_locked
from boxmunge.commands.pause_cmd import pause_locked
from boxmunge.commands.recover_cmd import recover_locked
from boxmunge.commands.restore import restore_locked
from boxmunge.commands.resume_cmd import alert_smoke_failed, hand_to_deploy_locked, resume_locked
from boxmunge.paths import BoxPaths
from boxmunge.snapshot_trust import TrustOptions

NO_RESULT = obj({})
# Without the pause snapshot, a deploy that ends the pause cannot roll back the data.
PAUSE_NO_SNAPSHOT = {
    **BOOLEAN, "x-tier": "govern",
    "description": "Pause without the snapshot a deploy that ends the pause would roll back "
                   "to (--no-snapshot).",
}
SKIP_SECURITY_CHECKS = {
    **BOOLEAN, "x-tier": "govern",
    "description": "Start without pulling the approved digests first "
                   "(--skip-security-checks).",
}
NO_SAFETY_SNAPSHOT = {
    **BOOLEAN, "x-tier": "govern",
    "description": "Restore without first snapshotting the data it overwrites "
                   "(--no-safety-snapshot).",
}
ALLOW_UNSIGNED = {
    **BOOLEAN, "x-tier": "govern",
    "description": "Accept the named snapshot though it has no signature file, for this "
                   "call only (--allow-unsigned).",
}
TRUST_KEY = {
    "type": "string", "pattern": "^bmsig-ed25519:[A-Za-z0-9_-]{43}$", "x-tier": "govern",
    "description": "Trust this signing key, as backup-key show prints it on the box that "
                   "made the snapshot, for this call only (--trust-key).",
}


def _pause(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("pause", lambda: pause_locked(
        params["project"], ctx.paths, params.get("reason"),
        no_snapshot=params.get("no_snapshot", False)))
    return {}


def _resume(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    project = params["project"]
    if params.get("no_start", False):
        run_core("resume", lambda: hand_to_deploy_locked(project, ctx.paths))
        return {}
    after_release = ctx.after_release
    if after_release is None:
        raise RuntimeError("project.resume ran outside the job worker, which alone "
                           "sets after_release for the smoke alert")
    kwargs = {"expected_images": ctx.plan["targets"]["images"]} if ctx.plan and "images" in ctx.plan["targets"] else {}
    rc, smoke_failure = resume_locked(project, ctx.paths,
                                      params.get("skip_security_checks", False), **kwargs)
    if smoke_failure is not None:
        # Pushover is a network call: it waits until the project lock is released.
        after_release(lambda: alert_smoke_failed(project, ctx.paths, smoke_failure))
    run_core("resume", lambda: rc)
    return {}


def _resume_check(params: dict[str, Any]) -> str | None:
    if params.get("no_start", False) and params.get("skip_security_checks", False):
        return "no_start starts nothing, so it takes no skip_security_checks"
    return None


def _backup(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    project = params["project"]
    kwargs = {"kind": BackupKind.PLUGIN} if ctx.principal.kind is PrincipalKind.PLUGIN else {}
    result = snapshot_locked(project, ctx.paths, **kwargs)
    run_core("backup", lambda: result.rc)
    if result.snapshot is None:
        if result.skipped is None:
            raise RuntimeError(f"The backup core for {project} exited 0 with neither a "
                               f"snapshot nor why it wrote none: a bug in snapshot_locked.")
        raise RuntimeError(f"The backup of {project} wrote no snapshot: {result.skipped}.")
    return {"snapshot": result.snapshot.name}


def _backup_check(params: dict[str, Any], paths: BoxPaths) -> str | None:
    """A project whose manifest sets backup: none has nothing to snapshot."""
    from boxmunge.backup_source import backup_source
    from boxmunge.manifest import ManifestError
    from boxmunge.plugin_store import installed
    from boxmunge.data_dirs import ReleaseStateError
    project = params["project"]
    try:
        manifest = backup_source(paths, project).manifest
    except (ManifestError, ReleaseStateError):
        return None  # the backup itself fails with the reason, as a normal failure
    if manifest is None or (manifest.get("backup") or {}).get("type", "none") != "none":
        return None
    # Only a project that would be refused reads the plugin registrations:
    # a plugin's data volume is backed up whatever its manifest says.
    plugin = installed(paths).get(project)
    if plugin is not None and plugin.data_limit_bytes is not None:
        return None
    return (f"Project {project}'s manifest sets backup: none, so there is nothing to "
            f"snapshot. Set backup.type, dump_command and service in its manifest.yml "
            f"and deploy it to enable backups.")


def _restore(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    trust = TrustOptions(allow_unsigned=params.get("allow_unsigned", False),
                         trust_key=params.get("trust_key"))
    run_core("restore", lambda: restore_locked(
        params["project"], ctx.paths,
        ctx.plan["targets"]["snapshot"] if ctx.plan else params.get("snapshot"),
        safety_snapshot=not params.get("no_safety_snapshot", False), trust=trust))
    return {}


def _restore_check(params: dict[str, Any]) -> str | None:
    try:
        TrustOptions(trust_key=params.get("trust_key"))
    except ValueError as e:
        return str(e)
    return None


def _recover(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("recover", lambda: recover_locked(params["project"], ctx.paths))
    return {}


def _abandon(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("prod-deploy", lambda: abandon_locked(params["project"], ctx.paths))
    return {}


def _govern_job(name: str, summary: str, handler: Handler, cli: str) -> Action:
    """A govern action run as a job under the project lock, closed to agents."""
    return Action(name=name, tier=Tier.GOVERN, summary=summary,
                  params=obj({"project": PROJECT}), result=NO_RESULT, handler=handler,
                  locks=("project",), job=True, cli=cli)


ACTIONS = (
    operate_job(
        "project.pause", "Stop a project behind its maintenance page (pause).",
        params={
            "reason": {"type": "string", "minLength": 1, "maxLength": 500,
                       "description": "Why it is paused; logged (--reason)."},
            "no_snapshot": PAUSE_NO_SNAPSHOT,
        },
        result=NO_RESULT, handler=_pause, cli="pause", param_check=non_blank("reason"),
    ),
    operate_job(
        "project.resume", "Bring a paused project back online (resume).",
        params={
            "skip_security_checks": SKIP_SECURITY_CHECKS,
            "no_start": {**BOOLEAN, "description": "Start nothing: hand the pause to the "
                                                   "next deploy (--no-start)."},
        },
        result=NO_RESULT, handler=_resume, cli="resume", param_check=_resume_check,
    ),
    operate_job(
        "project.backup", "Take an encrypted snapshot of a project's data (backup).",
        params={}, result=obj({"snapshot": STRING}), handler=_backup, cli="backup",
        state_check=_backup_check,
    ),
    operate_job(
        "project.restore", "Restore a project's data from a snapshot (restore).",
        params={
            "snapshot": {"type": "string", "minLength": 1, "maxLength": 200,
                         "description": "The snapshot's file name, as backups.list gives "
                                        "it; the newest when omitted."},
            "no_safety_snapshot": NO_SAFETY_SNAPSHOT,
            "allow_unsigned": ALLOW_UNSIGNED,
            "trust_key": TRUST_KEY,
        },
        result=NO_RESULT, handler=_restore, cli="restore", param_check=_restore_check,
    ),
    _govern_job("project.recover", "Restart the build the health monitor stopped (recover).",
                _recover, "recover"),
    _govern_job("project.abandon_install",
                "Undo an open install before its hook ran (prod-deploy --abandon).",
                _abandon, "prod-deploy"),
)
