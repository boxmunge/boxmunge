# SPDX-License-Identifier: Apache-2.0
"""Project scope checks apply to ordinary reads and every SSE refresh."""
from boxmunge.api.jobs import JobStore
from boxmunge.api.worker_identity import PROC
from boxmunge.api.plugin_grants import PluginGrant
from boxmunge.api.result import ActionError, ErrorCode


def check(grant: PluginGrant, name: str, params: dict, paths, result_schemas, *, proc=PROC) -> None:
    if name in {"appearance.get", "appearance.set", "themes.list", "themes.asset"}:
        return
    if name == "sessions.end":
        from boxmunge.api.plugin_grants import require_session_end
        require_session_end(grant)
        return
    if "project" in params and not grant.allows(params["project"]):
        _refuse()
    if name in {"job.get", "job.events"}:
        record = JobStore(paths, proc=proc, result_schemas=result_schemas).get(params["id"])
        if record is not None and record["action"] == "sessions.end":
            from boxmunge.api.plugin_grants import require_security
            require_security(grant)
            if record["principal"] != grant.principal.id:
                _refuse()
            return
        if record is None or not grant.allows(record["project"]):
            _refuse()
    if grant.all_tier is None and "project" not in params and name not in {"job.get", "job.events"}:
        if name == "projects.list":
            raise ActionError(ErrorCode.FORBIDDEN,
                              "projects.list needs an all-project default and accepts no project parameter. "
                              "Use the catalog's project_tiers or the authorized fleet snapshot, then call project.get for a chosen name.")
        raise ActionError(ErrorCode.FORBIDDEN,
                          "This box-wide read needs all-project coverage. Choose an explicit project in the plugin's grant.")


def filter_result(grant: PluginGrant, name: str, data: dict) -> dict:
    if name == "jobs.list":
        return {**(data if grant.all_tier is not None else {}), "jobs": [j for j in data["jobs"] if (
            grant.security_view and j["principal"] == grant.principal.id if j["action"] == "sessions.end"
            else grant.all_tier is not None or grant.allows(j["project"]))]}
    if grant.all_tier is not None:
        return data
    if name == "status.get":
        return {"projects": [p for p in data["projects"] if grant.allows(p["project"])]}
    if name == "projects.list":
        return {"projects": [p for p in data["projects"] if grant.allows(p)]}
    if name == "health.get":
        return {"healthy": False, "exit_code": 1, "checks": [{"name": "scope", "status": "skip",
            "detail": "Box-wide health needs a grant for all projects. Use project.health for each project."}]}
    return data


def _refuse() -> None:
    raise ActionError(ErrorCode.FORBIDDEN, "This project or job is outside the plugin's grant. Choose an allowed project.")
