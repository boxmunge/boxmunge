# SPDX-License-Identifier: Apache-2.0
"""invoke(): the one path every frontend takes to run an action.

1. Look up the action (unknown: not_found).
2. Check the principal's grant, then the tiers this server serves
   (forbidden).
3. Validate the parameters (invalid_params, listing every violation).
   A parameter marked x-tier raises the call's tier: check the grant and
   the served tiers again for that tier (forbidden, naming the parameter
   and the SSH command). Check the target project grant and scope before
   project-name validation or any action param_check or state_check
   (invalid_params with its message). A session with an identity is checked
   against the live access file at the same point (project_scope), and again
   just before the handler, under its locks. A project agent's presets
   replace the grant check of step 2, not the x-tier one.
4. Installed plugins resolve policy and project consent before action state.
   Permitted operations still need a live session or verified passkey approval
   according to the action risk; smoke execution uses the session ceremony.
5. For any tier but observe, write the "accepted" audit record; if it
   cannot be written, refuse with unavailable and run nothing.
6. Inline actions: take the locks, run the handler, validate its result.
7. For any tier but observe, write the outcome record.

A supervisor_only action is never queued, job or not: the job worker runs
as the deploy user and could not tell a queue file the supervisor wrote
from one deploy forged, so it refuses them all. Called by the supervisor
account (operator:supervisor, root), it runs inline here as in step 6,
under the locks its job would take, and its core's non-zero exit
(CoreFailed) is `failed`. Any other principal is refused in step 2.

A job action needs an Invoker made with jobs=True (unavailable otherwise).
After step 4 its project must exist (not_found) and no upgrade may hold the
jobs gate (unavailable, UPGRADE_REFUSAL). Then it gets an id, the accepted
record names that id, old jobs are pruned and the queued record is
published durably. A failed prune or publish is audited as failed: an
OSError is unavailable naming the step, a StateError is failed with its
message, and either way nothing was queued. invoke takes no lock for a job and writes no
outcome: the worker does both.

Every refusal in steps 1-4 is audited. A handler that hits unreadable box
state (PROJECT_INPUT_ERRORS) fails with `failed` and the reason; any other
exception is a bug and propagates to the caller after the outcome record.
"""
from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timezone
from typing import Any
import threading

from boxmunge.api.security_ceremony import INLINE_CEREMONIES, evidence_params
from boxmunge.api.admission import write as write_admission
from boxmunge.access.presets import CLASSES
from boxmunge.api import plugin_scope, project_scope
from boxmunge.api.authorization import Authorized, seal
from boxmunge.api.audit import AuditError, AuditLog, audit_record, redact
from boxmunge.api.actions._common import existing_project
from boxmunge.api.plans import require_plan, resolution_lock
from boxmunge.api.context import ActionContext, HostProbe
from boxmunge.api.job_capture import CoreFailed
from boxmunge.api.job_gate import UPGRADE_REFUSAL, upgrade_holds_gate
from boxmunge.api.job_retention import prune
from boxmunge.api.job_writer import new_record, publish
from boxmunge.api.param_tiers import param_tier_refusal
from boxmunge.api.principal import Principal, PrincipalKind, Tier, refusal, supervisor_refusal
from boxmunge.api.registry import Action, Registry
from boxmunge.api.result import ActionError, ActionResult, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.fileutil import LockError, exclusive_lock, project_lock
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.log import log_error
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name
from boxmunge.state import StateError
from boxmunge.ulid import generate_ulid

ALL_TIERS = frozenset(Tier)
# A refused name is client-chosen; the audit log keeps only its head.
MAX_AUDITED_NAME = 128
# Inline only to consume a session proof; success returns nothing sensitive.
QUIET_SUCCESS_READS = frozenset({"walls.list"})


class Invoker:
    def __init__(self, registry: Registry, paths: BoxPaths, host: HostProbe,
                 audit: AuditLog, *, served_tiers: frozenset[Tier] = ALL_TIERS,
                 jobs: bool = False, authorization=None, app_relay=None,
                 access: project_scope.AccessSource | None = None) -> None:
        self._registry = registry
        self._paths = paths
        self._host = host
        from boxmunge.api.worker_identity import PROC
        self._proc = getattr(host, "job_proc", PROC)
        self._audit = audit
        self._served = served_tiers
        self._jobs = jobs
        self._authorization = authorization
        self._app_relay = app_relay
        self._access = access
        from boxmunge.api.refusal_budget import RefusalBudget
        self._refusals = RefusalBudget(audit.append)
        self._read_guard, self._read_slots = threading.Lock(), {}

    @property
    def paths(self) -> BoxPaths:
        return self._paths

    def catalog(self, principal: Principal) -> list[dict[str, Any]]:
        """Catalog entries for every action *principal* may call here."""
        grant = None
        if self._authorization is not None and principal.kind is PrincipalKind.PLUGIN:
            grant = self._authorization.grants.authorize(principal, {})
        result = []
        for action in self._registry.available_to(principal):
            if action.tier not in self._served or action.name.startswith("app.") and self._app_relay is None:
                continue
            if grant is not None:
                from boxmunge.api.plugin_catalog import entry_for
                entry = entry_for(self._paths, grant, action)
                if entry is not None:
                    result.append(entry)
                continue
            if principal.kind is PrincipalKind.PLUGIN and action.tier is Tier.OPERATE:
                continue
            result.append(action.catalog_entry())
        return result

    def invoke(self, name: str, params: Any, principal: Principal,
               approval: dict[str, Any] | None = None, *,
               command: str | None = None, session_proof: str | None = None) -> ActionResult:
        """*command* is the boxmunge-server command line the caller ran, when
        it was not `job run`: a supervisor_only refusal names that form."""
        action, access = self._admit(name, params, principal, approval, command)
        project = access.project_ref(params)
        authorized = None
        if self._authorization is not None and principal.kind is PrincipalKind.PLUGIN:
            if name in INLINE_CEREMONIES:
                try:
                    authorized = self._authorization.check(action, params, principal, approval, session_proof)
                except ActionError as exc:
                    self._refusal(principal, name, exc)
                    raise
            elif action.tier is Tier.OPERATE:
                # A single publication lock serializes same-approval retries, including
                # restart after a synced sidecar but before queue publication.
                with exclusive_lock(self._paths.jobs_dir / "plugin-publish.lock"):
                    existing = self._existing_plugin_job(action, params, principal, approval)
                    if existing is not None:
                        return existing
                    try:
                        authorized = self._authorization.check(action, params, principal, approval, session_proof)
                    except ActionError as exc:
                        self._refusal(principal, name, exc)
                        raise
                    try:
                        with resolution_lock(params, self._paths):
                            from boxmunge.api.plans import revalidate
                            revalidate(action.name, params, self._paths, authorized.execution, resolver=action.resolve)
                            return self._publish(action, params, redact(action.params, params), principal, authorized)
                    except LockError as exc:
                        error = ActionError(ErrorCode.BUSY, "This project is busy. Nothing was queued. Retry the identical approval while it is still valid.")
                        self._refusal(principal, name, error)
                        raise error from exc
        safe_params = redact(action.params, params)
        if name in INLINE_CEREMONIES and authorized is not None:
            safe_params = {**safe_params, **evidence_params(authorized)}
        if action.job and not action.supervisor_only:
            return self._publish(action, params, safe_params, principal, project=project)
        audited = action.tier is not Tier.OBSERVE or (name in INLINE_CEREMONIES and principal.kind is PrincipalKind.PLUGIN)
        # walls.list is inline only to consume a session proof; like other observe
        # reads it returns nothing sensitive, so success is not audited. Failures are.
        quiet = name in QUIET_SUCCESS_READS
        if audited and not quiet:
            self._accepted(principal, name, safe_params, project=project)
        try:
            data = self._run(action, params, principal, authorized=authorized)
        except ActionError as e:
            if audited:
                self._outcome(principal, name, safe_params, "failed", e.code.value, e.message,
                              project=project)
            raise
        except BaseException as e:
            if audited:
                # Type only: the text can carry handler data (log lines, paths). The
                # server logs the full traceback to the operational log.
                self._outcome(principal, name, safe_params, "failed", ErrorCode.FAILED.value,
                              f"internal error: {type(e).__name__}", project=project)
            raise
        if audited and not quiet:
            self._outcome(principal, name, safe_params, "succeeded", project=project)
        if self._authorization is not None and principal.kind is PrincipalKind.PLUGIN:
            # Re-read the grant after the handler too. A revocation cannot leak a
            # response assembled under a grant that has since been narrowed.
            grant = self._authorization.grants.authorize(principal, params)
            from boxmunge.api.plugin_permissions import enforce
            enforce(self._paths, grant, name, params)
            data = plugin_scope.filter_result(grant, name, data, self._paths)
        return ActionResult(action=name, data=data)

    def _existing_plugin_job(self, action, params, principal, approval):
        if not isinstance(approval, dict) or set(approval) != {"approval_id"}:
            return None
        import re
        from boxmunge.api.jobs import JobStore, JOB_ID_PATTERN
        from boxmunge.api.admission import canonical
        identifier = approval["approval_id"]
        if not isinstance(identifier, str) or not re.fullmatch(JOB_ID_PATTERN, identifier):
            raise ActionError(ErrorCode.APPROVAL_INVALID, "Approval id must be a 26-character ULID. Request a fresh approval.")
        record = JobStore(self._paths, proc=self._proc, result_schemas=self._result_schema_of).get(approval["approval_id"])
        if record is None:
            return None
        if (record["action"] != action.name or record["principal"] != principal.id
                or record["params"] != canonical(params)):
            raise ActionError(ErrorCode.APPROVAL_INVALID, "Approval id already belongs to another call. Request a new approval.")
        return ActionResult(action=action.name, data=record, job=True)

    def _admit(self, name: str, params: Any, principal: Principal,
               approval: dict[str, Any] | None, command: str | None = None) -> tuple[Action, project_scope.Access]:
        """Steps 1-4 and the job check: everything that refuses before running."""
        try:
            action = self._registry.get(name)
            project_agent = principal.kind is PrincipalKind.PROJECT_AGENT
            if not project_agent and action.kinds is not None and principal.kind not in action.kinds:
                raise ActionError(ErrorCode.FORBIDDEN, "This action is available only through an installed plugin. Use its dashboard.")
            why = project_scope.preset_refusal(principal, action) if project_agent else (
                refusal(principal, action.tier, agent_allowed=action.agent_allowed) or (
                    supervisor_refusal(principal, name, params, command)
                    if action.supervisor_only else None))
            if why is not None:
                raise ActionError(ErrorCode.FORBIDDEN, why)
            if action.tier not in self._served:
                raise ActionError(ErrorCode.FORBIDDEN,
                                  f"This server does not serve {action.tier.value} actions.")
            if not isinstance(params, dict):
                raise ActionError(ErrorCode.INVALID_PARAMS, "params must be a JSON object.")
            violations = validate(action.params, params)
            if violations:
                raise ActionError(ErrorCode.INVALID_PARAMS,
                                  f"Parameters for {name} do not match its schema.",
                                  {"violations": violations})
            why = param_tier_refusal(action, params, principal, self._served)
            if why is not None:
                raise ActionError(ErrorCode.FORBIDDEN, why)
            access = project_scope.authorize(self._access, principal, action, params, self._paths)
            if self._authorization is not None and principal.kind is PrincipalKind.PLUGIN:
                grant = self._authorization.grants.authorize(principal, params)
                from boxmunge.api.plugin_permissions import enforce
                enforce(self._paths, grant, name, params)
                plugin_scope.check(grant, name, params, self._paths,
                                   self._result_schema_of, proc=self._proc)
            if name == "appearance.set" and self._authorization is None:
                raise ActionError(ErrorCode.UNAVAILABLE, "Appearance changes need an installed UI and its login session.")
            if name == "walls.list" and self._authorization is None:
                raise ActionError(ErrorCode.UNAVAILABLE, "Status screen listing needs an installed UI and its login session.")
            if self._authorization is None or principal.kind is not PrincipalKind.PLUGIN:
                _check_approval(action, principal, approval)
            # Project validation can read the registry or manifest. Authorize first.
            if isinstance(params.get("project"), str):
                try:
                    validate_project_name(params["project"], paths=self._paths)
                except InvalidProjectName as exc:
                    raise ActionError(ErrorCode.INVALID_PARAMS, str(exc)) from exc
            problem = action.param_check(params) if action.param_check else None
            if problem is not None:
                raise ActionError(ErrorCode.INVALID_PARAMS, problem)
            problem = action.state_check(params, self._paths) if action.state_check else None
            if problem is not None:
                raise ActionError(ErrorCode.INVALID_PARAMS, problem)
            if action.supervisor_only and "project" in params:
                existing_project(self._paths, params["project"])
            elif action.job:
                self._check_job(action, params)
        except ActionError as e:
            self._refusal(principal, name, e)
            raise
        return action, access

    def _check_job(self, action: Action, params: dict[str, Any]) -> None:
        if not self._jobs:
            raise ActionError(ErrorCode.UNAVAILABLE,
                              f"{action.name} runs as a job, and this server has no job runner.")
        if "project" in params:
            existing_project(self._paths, params["project"])
        if upgrade_holds_gate(self._paths):
            raise ActionError(ErrorCode.UNAVAILABLE, UPGRADE_REFUSAL)

    def _accepted(self, principal: Principal, name: str, params: dict[str, Any],
                  job: str | None = None, project: dict[str, str] | None = None) -> None:
        """The accepted record; unavailable (and nothing runs) if it cannot be written."""
        try:
            self._audit.append(audit_record(principal.id, name, "accepted",
                                            params=params, job=job, project=project,
                                            **principal.session))
        except AuditError as e:
            log_error("audit", f"refused {name} for {principal.id}: {e}", self._paths)
            raise ActionError(
                ErrorCode.UNAVAILABLE,
                f"The audit log cannot be written, so {name} did not run: {e}",
            ) from e

    def _publish(self, action: Action, params: dict[str, Any], safe_params: dict[str, Any],
                 principal: Principal, authorized: Authorized | None = None, *,
                 project: dict[str, str] | None = None) -> ActionResult:
        """Queue a job action durably and return its record."""
        name = action.name
        job_id = authorized.job_id if authorized and authorized.job_id else generate_ulid()
        if authorized:
            safe_params = {**safe_params, "_ui_session": authorized.evidence["session"],
                           "_passkey": authorized.evidence["credential"]}
        self._accepted(principal, name, safe_params, job=job_id, project=project)
        now = datetime.now(timezone.utc)
        queued = self._paths.jobs_queue / f"{job_id}.json"
        step = "building the job record"
        try:
            record = new_record(job_id, name, params, principal.id, params.get("project"), now)
            record |= principal.session
            step = f"pruning old jobs in {self._paths.jobs_dir}"
            prune(self._paths, now)
            if principal.kind is not PrincipalKind.OPERATOR:
                step = "resolving and durably writing admission evidence"
                if principal.kind is PrincipalKind.PROJECT_AGENT and name in CLASSES["release"].actions:
                    require_plan(name, resolver=action.resolve, caller="project key's")
                if authorized:
                    plan = seal(record, authorized, self._authorization.key)
                elif "project" in action.locks:
                    with resolution_lock(params, self._paths):
                        plan = action.resolve(params, self._paths) if action.resolve else {}
                else:
                    plan = action.resolve(params, self._paths) if action.resolve else {}
                if authorized:
                    from boxmunge.api.admission import reuse_or_write
                    reuse_or_write(self._paths, record, plan)
                else:
                    write_admission(self._paths, record, plan)
            step = f"writing the queued record {queued}"
            published = publish(self._paths, record)
        except LockError as exc:
            error = ActionError(ErrorCode.BUSY,
                                f"The project lock is held while resolving {name}: {exc}. "
                                "Nothing was queued; retry the identical call shortly.")
            self._outcome(principal, name, safe_params, "failed", error.code.value,
                          error.message, job=job_id, project=project)
            raise error from exc
        except ActionError as exc:
            self._outcome(principal, name, safe_params, "failed", exc.code.value,
                          exc.message, job=job_id, project=project)
            raise
        except OSError as e:
            error = ActionError(ErrorCode.UNAVAILABLE,
                                f"Job {job_id} for {name} was not queued, so it will not run: "
                                f"{step} failed: {e}. Fix the cause, then make the call again.")
            self._outcome(principal, name, safe_params, "failed", error.code.value,
                          error.message, job=job_id, project=project)
            raise error from e
        except StateError as e:
            self._outcome(principal, name, safe_params, "failed", ErrorCode.FAILED.value,
                          str(e), job=job_id, project=project)
            raise ActionError(ErrorCode.FAILED, str(e)) from e
        except BaseException as e:
            self._outcome(principal, name, safe_params, "failed", ErrorCode.FAILED.value,
                          f"internal error while {step}: {type(e).__name__}: {e}", job=job_id, project=project)
            raise
        if not published:
            message = (f"Job ID {job_id} for {name} is already taken ({queued} or "
                       f"{self._paths.jobs_dir / f'{job_id}.json'} exists). This is a "
                       f"boxmunge bug; please report it.")
            self._outcome(principal, name, safe_params, "failed", ErrorCode.FAILED.value,
                          message, job=job_id, project=project)
            raise ActionError(ErrorCode.FAILED, message)
        return ActionResult(action=name, data=record, job=True)

    def _run(self, action: Action, params: dict[str, Any],
             principal: Principal, *, authorized=None) -> dict[str, Any]:
        ctx = ActionContext(principal=principal, paths=self._paths, host=self._host,
                            result_schemas=self._result_schema_of, app_relay=self._app_relay,
                            approving_credential=authorized.evidence["credential"] if authorized else None,
                            plan=authorized.execution if authorized else None)
        with ExitStack() as stack:
            if principal.kind is PrincipalKind.PLUGIN and action.name in ("app.catalog", "app.data"):
                with self._read_guard:
                    slots = self._read_slots.setdefault(principal.id, threading.BoundedSemaphore(2))
                if not slots.acquire(blocking=False):
                    raise ActionError(ErrorCode.BUSY, "Two app reads are in progress for this plugin; retry when one finishes.")
                stack.callback(slots.release)
            if "project" in action.locks:
                project = params["project"]
                try:
                    stack.enter_context(project_lock(project, self._paths))
                except LockError as e:
                    raise ActionError(ErrorCode.BUSY, str(e),
                                      {"lock": "project", "project": project}) from e
            try:
                access = project_scope.authorize(self._access, principal, action, params, self._paths)
                data = project_scope.read(access, action, params, ctx)
            except PROJECT_INPUT_ERRORS as e:
                raise ActionError(ErrorCode.FAILED, str(e)) from e
            except CoreFailed as e:   # a job core run inline (supervisor_only)
                raise ActionError(ErrorCode.FAILED, f"{action.name} failed: {e}; its "
                                  f"ERROR lines above say why") from e
        violations = validate(action.result, data, result_schemas=self._result_schema_of)
        if violations:
            log_error("api", f"{action.name} returned a result outside its schema",
                      self._paths, detail={"violations": violations})
            raise ActionError(
                ErrorCode.FAILED,
                f"{action.name} returned a result that does not match its schema. "
                f"This is a boxmunge bug; please report it.",
                {"violations": violations[:20]},
            )
        return data

    def _result_schema_of(self, name: str) -> dict[str, Any] | None:
        """The result schema of action *name*, for x-result-of-action."""
        try:
            return self._registry.get(name).result
        except ActionError:
            return None

    def _refusal(self, principal: Principal, name: str, error: ActionError) -> None:
        record = audit_record(principal.id, _audited_name(name), "refused",
                              code=error.code.value, message=error.message, **principal.session)
        try:
            self._refusals.record(principal.id, record)
        except AuditError as e:
            log_error("audit", f"could not record the refusal of {name} for "
                      f"{principal.id}: {e}", self._paths)

    def _outcome(self, principal: Principal, name: str, params: dict[str, Any],
                 outcome: str, code: str | None = None, message: str | None = None,
                 job: str | None = None, project: dict[str, str] | None = None) -> None:
        record = audit_record(principal.id, name, outcome, params=params,
                              code=code, message=message, job=job, project=project,
                              **principal.session)
        try:
            self._audit.append(record)
        except AuditError as e:
            log_error("audit", f"could not record the outcome of {name}: {e}",
                      self._paths, detail={"outcome": outcome, "principal": principal.id})
            notify(self._paths, "boxmunge: audit log write failed",
                   f"The outcome ({outcome}) of {name} by {principal.id} was not "
                   f"recorded: {e}", component="audit", priority=1)


def _audited_name(name: str) -> str:
    if len(name) <= MAX_AUDITED_NAME:
        return name
    return f"{name[:MAX_AUDITED_NAME]}...({len(name) - MAX_AUDITED_NAME} more characters)"


def _check_approval(action: Action, principal: Principal,
                    approval: dict[str, Any] | None) -> None:
    needs_approval = principal.kind is PrincipalKind.PLUGIN and action.tier is Tier.OPERATE
    if not needs_approval:
        if approval is not None:
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              "approval is accepted only on operate calls from plugins.")
        return
    if approval is None:
        raise ActionError(ErrorCode.APPROVAL_REQUIRED,
                          f"{action.name} needs the operator's approval for this call.")
    raise ActionError(ErrorCode.APPROVAL_INVALID,
                      "This server cannot verify approvals, so no operate call from a "
                      "plugin can run.")
