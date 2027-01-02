# SPDX-License-Identifier: Apache-2.0
"""What a session with an identity may do now, asked of the access file.

A project agent's presets decide which actions it may run, in place of the
action's tier and kinds (preset_refusal). authorize() then checks the live
access file for every request the key makes: the credential, its principal,
the grants in force, and that `project` is one the key holds. read() narrows
the answer of a filtered action to those projects; another project's job or
domain answers as one that does not exist. So does a job, or a log entry, from
before the project was enrolled: its name may have been another project's.

The access file is reached through one seam, an AccessSource: a function that
returns a fresh AccessView. Any fault while checking is a refusal.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Mapping

from boxmunge.access.ids import parse_time
from boxmunge.access.presets import CLASSES, PRESETS, SCOPE_BOX, SCOPE_FILTERED
from boxmunge.access.schema import PresetGrant
from boxmunge.access.view import AccessView
from boxmunge.api.principal import SUPERVISOR_VIA, Principal, PrincipalKind
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.timefmt import utc_timestamp
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.api.context import ActionContext
    from boxmunge.api.registry import Action

AccessSource = Callable[[], AccessView]
_NOTHING_RUN = "Nothing was run"
_BOX_FILE = ("Part of the box's own state could not be read, so this answer may be "
             "incomplete. Ask the box's owner to check it.")
_STALE = "The box's live state could not be refreshed, so this answer may be out of date."


@dataclass(frozen=True)
class Access:
    """The projects this call may touch. *names* is None for the owner: every
    project. *ids* maps the project names in the access file to their ids, and
    *enrolled* a project agent's to when each was enrolled."""

    names: frozenset[str] | None = None
    ids: Mapping[str, str] = field(default_factory=dict)
    enrolled: Mapping[str, datetime] = field(default_factory=dict)

    def project_ref(self, params: dict[str, Any]) -> dict[str, str] | None:
        """The call's project for its audit line, or None."""
        name = params.get("project")
        return {"id": self.ids[name], "name": name} if name in self.ids else None

    def covers(self, project: str | None, at: str) -> bool:
        """Whether a row of *project* from the time *at* is this project
        agent's: one of its projects, and not from before its enrolment."""
        if project not in self.enrolled:
            return False
        when = utc_timestamp(at, f"the time of a job or log entry of {project}")
        return datetime.fromisoformat(when) >= self.enrolled[project]


def preset_refusal(principal: Principal, action: Action) -> str | None:
    """Why no preset the project agent holds covers *action*, or None."""
    if action.scope == SCOPE_BOX or action.supervisor_only:
        return f"{action.name} is the owner's; a project key may not run it."
    if action.name in CLASSES["session"].actions or any(
            PRESETS[grant.preset].allows_action(action.name) for grant in principal.grants):
        return None
    return f"Your key's access does not cover {action.name}. See it with: boxmunge access whoami"


def authorize(source: AccessSource | None, principal: Principal, action: Action,
              params: dict[str, Any], paths: BoxPaths) -> Access:
    """What *principal* may touch with this call, from the live access file.
    A forbidden ActionError when it may not make the call."""
    if principal.pid is None or (principal.via == SUPERVISOR_VIA and principal.credential is None):
        return Access()         # no identity to check, or root itself
    return _checked(paths, principal.id, lambda: _authorize(_view(source), principal, action, params))


def rebuild(source: AccessSource | None, record: dict[str, Any], paths: BoxPaths) -> Principal:
    """The principal of a queued job, with the grants in force now."""
    def build() -> Principal:
        view, pid = _view(source), record["principal"]
        via, credential, client = (record.get(key) for key in ("via", "credential", "client"))
        if pid == view.access.owner:
            return Principal.owner(pid, via, credential, client)
        _check_credential(view, pid, credential)
        return Principal.project_agent(pid, via, credential, _grants(view, pid), client)
    return _checked(paths, record["principal"], build)


def _checked(paths: BoxPaths, principal_id: str, check: Callable[[], Any]) -> Any:
    try:
        return check()
    except ActionError:
        raise
    except Exception as exc:  # noqa: BLE001 - a check that cannot finish is a refusal
        log_error("access", f"the access check for {principal_id} failed: "
                  f"{type(exc).__name__}: {exc}", paths)
        raise _forbidden(f"{_NOTHING_RUN}; your access could not be checked. Ask the box's "
                         f"owner to look at the box's log.") from exc


def _forbidden(message: str) -> ActionError:
    return ActionError(ErrorCode.FORBIDDEN, message)


def _view(source: AccessSource | None) -> AccessView:
    if source is None:
        raise RuntimeError("no access source is configured for this caller")
    return source()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _grants(view: AccessView, pid: str) -> tuple[PresetGrant, ...]:
    return tuple(g for g in view.grants_for(pid, _now()) if isinstance(g, PresetGrant))


def _check_credential(view: AccessView, pid: str, credential: str) -> None:
    why = view.credential_refusal(credential, _now())
    if why is not None:
        revoked = view.revocation(credential)
        raise _forbidden(f"{_NOTHING_RUN}; the key was revoked at {revoked.revoked_at}: {revoked.reason}"
                         if revoked else f"{_NOTHING_RUN}; {why}")
    if view.access.credentials[credential].principal != pid:
        raise _forbidden(f"{_NOTHING_RUN}; {credential} does not belong to {pid}.")


def _authorize(view: AccessView, principal: Principal, action: Action,
               params: dict[str, Any]) -> Access:
    _check_credential(view, principal.pid, principal.credential)
    is_owner = principal.pid == view.access.owner
    if is_owner != (principal.kind is PrincipalKind.OPERATOR):
        raise _forbidden(f"{_NOTHING_RUN}; {principal.pid} is not the session it was.")
    if is_owner:
        return Access(ids={name: row.id for name, row in view.access.projects.items()})
    why = preset_refusal(principal, action)
    if why is not None:
        raise _forbidden(why)
    session = {grant.id for grant in principal.grants}
    ids = {}
    for grant in _grants(view, principal.pid):
        name = view.project_name(grant.project)
        if grant.id in session and name is not None and PRESETS[grant.preset].allows_action(action.name):
            ids[name] = grant.project
    if "project" in params and params["project"] not in ids:
        raise _forbidden(f"Your key may not run {action.name} on {params['project']!r}. "
                         f"See its projects with: boxmunge access whoami")
    if not ids and action.name not in CLASSES["session"].actions:
        raise _forbidden(f"{_NOTHING_RUN}; your key has no access in force that covers {action.name}.")
    return Access(frozenset(ids), ids, {name: parse_time(view.access.projects[name].enrolled_at)
                                        for name in ids})


# --- narrowing the answer of a filtered action ------------------------------

_Call = Callable[[dict[str, Any]], dict[str, Any]]


def read(access: Access, action: Action, params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    """The action's answer: whole for the owner, else narrowed to *access*."""
    def call(given: dict[str, Any]) -> dict[str, Any]:
        return action.handler(given, ctx)
    if access.names is None or action.scope != SCOPE_FILTERED:
        return call(params)
    from boxmunge.fleet import PROJECT_INPUT_ERRORS
    try:
        data = READERS[action.name](call, params, ctx, access)
    except PROJECT_INPUT_ERRORS as exc:     # the text may quote another project's files
        log_error("access", f"{action.name} for a project key: {type(exc).__name__}: {exc}", ctx.paths)
        raise ActionError(ErrorCode.FAILED, f"{action.name} could not read the box's state. "
                          f"Ask the box's owner to look at the box's log.") from exc
    return {**data, "stale": _STALE} if data.get("stale") else data


def _rows(key: str) -> Callable[..., dict[str, Any]]:
    """An answer whose list *key* has one row per project, or row["project"]."""
    def reader(call: _Call, params, ctx, access) -> dict[str, Any]:
        data = call(params)
        return {**data, key: [row for row in data[key]
                              if (row["project"] if isinstance(row, dict) else row) in access.names]}
    return reader


def _by_project(call: _Call, params: dict[str, Any], names: frozenset[str],
                **changed: Any) -> list[dict[str, Any]]:
    """One answer per project, so each project's own rows fill the limit."""
    wanted = [params["project"]] if "project" in params else sorted(names)
    return [call({**params, **changed, "project": name}) for name in wanted]


def _jobs_list(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.api.actions.jobs import JOBS_LIMIT_DEFAULT, JOBS_LIMIT_MAX
    # Each answer is newest first, so jobs from before the enrolment never use up the limit.
    answers = _by_project(call, params, access.names, limit=JOBS_LIMIT_MAX)
    jobs = sorted((job for answer in answers for job in answer["jobs"] if _job_shown(job, access)),
                  key=lambda job: (job["created_at"], job["id"]), reverse=True)
    live = {key: value for key, value in answers[0].items() if key in ("collected_at", "stale")}
    return {"jobs": jobs[:params.get("limit", JOBS_LIMIT_DEFAULT)], **live}


def _oplog(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.api.actions.logs import OPLOG_TAIL_DEFAULT
    # Each answer is the newest entries, so those from before the enrolment never use up the tail.
    entries = sorted((entry for answer in _by_project(call, params, access.names)
                      for entry in answer["entries"] if access.covers(entry["project"], entry["ts"])),
                     key=lambda entry: entry["ts"])
    return {"entries": entries[-params.get("tail", OPLOG_TAIL_DEFAULT):]}


def _job_shown(job: dict[str, Any], access: Access) -> bool:
    # An app.action job's result is app data, which only the owner reads.
    return not job["action"].startswith("app.") and access.covers(job["project"], job["created_at"])


def _job(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.api.actions.jobs import find_job, no_such_job
    try:
        shown = _job_shown(find_job(ctx, params["id"]), access)
    except StateError as exc:   # whose job it is, or from when, cannot be told
        log_error("access", f"a project key asked for job {params['id']}: {exc}", ctx.paths)
        raise no_such_job(params["id"]) from exc
    if not shown:
        raise no_such_job(params["id"])
    return call(params)


def _domain_lookup(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.api.actions.domains import no_such_domain
    from boxmunge.domain_index import collect, lookup, normalise
    names = access.names
    domain = normalise(params["domain"])
    try:
        data = call(params)
    except ActionError as exc:      # its text may name other projects
        own = lookup([entry for entry in collect(ctx.paths) if entry.project in names], domain)
        if exc.code is ErrorCode.CONFLICT and own:
            raise ActionError(ErrorCode.CONFLICT, f"{domain} matches your wildcard host "
                              f"{own[0].domain.name}, but not every project's domains could be read, "
                              f"so another may serve it. Ask the box's owner.") from exc
        raise no_such_domain(domain) from exc
    matches = [match for match in data["matches"] if match["project"] in names]
    if not matches:
        raise no_such_domain(domain)
    return {**data, "matches": matches,
            "unreadable": [name for name in data["unreadable"] if name in names]}


def _narrow_unreadable(rows: list[dict[str, Any]], key: str, names: frozenset[str]) -> list[dict[str, Any]]:
    """The key's own rows, and one that stands for any fault of the box itself."""
    kept = [row for row in rows if row[key] in names]
    return kept + ([{key: None, "error": _BOX_FILE}] if any(row[key] is None for row in rows) else [])


def _supply_chain_summary(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.supply_chain.views import tier_counts
    names = access.names
    data = call(params)
    targets = [target for target in data["targets"] if target["target"] in names]
    return {**data, "targets": targets,
            "counts": None if data["counts"] is None else tier_counts(targets),
            "unreadable": _narrow_unreadable(data["unreadable"], "target", names)}


def _security_summary(call: _Call, params, ctx, access) -> dict[str, Any]:
    from boxmunge.api.actions.security import project_totals
    names = access.names
    data = call(params)
    held = data["held_by_breaker"]
    unreadable = _narrow_unreadable(data["unreadable"], "project", names)
    totals, more = project_totals(ctx.paths, sorted(names - {row["project"] for row in unreadable}))
    if data["tier_counts"] is None:
        totals["tier_counts"] = None
    return {
        **data, **totals,
        "projects_count": len(names),
        "quarantined": [row for row in data["quarantined"] if row["project"] in names],
        "at_risk_running": [name for name in data["at_risk_running"] if name in names],
        "active_suppressions_host": 0, "host_suppressions": [],
        "held_by_breaker": {"projects": [row for row in held["projects"] if row["project"] in names],
                            "error": _BOX_FILE if held["error"] else None},
        "unreadable": unreadable + more,
    }


# Every filtered action a preset allows has its reader here; without one the
# call fails (a guard test lists them).
READERS: Mapping[str, Callable[..., dict[str, Any]]] = {
    "platform.info": lambda call, params, ctx, access: call(params),
    "status.get": _rows("projects"), "projects.list": _rows("projects"),
    "domains.list": _rows("projects"), "inbox.list": _rows("bundles"),
    "domain.lookup": _domain_lookup, "oplog.query": _oplog,
    "jobs.list": _jobs_list, "job.get": _job, "job.events": _job,
    "security.summary": _security_summary, "supply_chain.summary": _supply_chain_summary,
    # Each answers for the calling key and its holder alone (access.asking).
    "access.whoami": lambda call, params, ctx, access: call(params),
    "access.request": lambda call, params, ctx, access: call(params),
    "access.requests": lambda call, params, ctx, access: call(params),
}
