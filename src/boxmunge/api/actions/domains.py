# SPDX-License-Identifier: Apache-2.0
"""Observe actions over the domains a box serves: domains.list,
domain.lookup, and project.tls_log (one project's certificate log)."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_FILTERED, SCOPE_PROJECT
from boxmunge.api.actions._common import PROJECT_PARAM, existing_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import (
    BOOLEAN, INTEGER, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, obj,
)
from boxmunge.api.timefmt import TIMESTAMP
from boxmunge.docker import DockerError
from boxmunge.domain_index import (
    DOMAIN_PATTERN, ENVIRONMENTS, EXACT, STATES, WILDCARD, ProjectDomains, collect, lookup,
    normalise, project_entry, serves, unreadable_projects, wildcard_trusted,
)
from boxmunge.tls_log import ENTRIES_MAX, project_tls_log

DOMAIN_PARAM: dict[str, Any] = {
    "type": "string", "pattern": DOMAIN_PATTERN,
    "description": "A domain name; case and one trailing dot are ignored.",
}
TLS_SINCE_DEFAULT = "24h"
TLS_SINCE_MAX_DAYS = 90
_MINUTES_PER = {"m": 1, "h": 60, "d": 24 * 60}
NULLABLE_NUMBER: dict[str, Any] = {"type": ["number", "null"]}

DOMAIN_VIEW = obj({"domain": STRING, "environment": enum(*ENVIRONMENTS),
                   "wildcard": BOOLEAN})
PROJECT_DOMAINS = obj({
    "project": STRING, "state": enum(*STATES),
    "problem": {"type": ["string", "null"],
                "description": "Why some or all of the project's domains are unknown."},
    "domains": arr(DOMAIN_VIEW),
})
MATCH_VIEW = obj({"project": STRING, "environment": enum(*ENVIRONMENTS), "host": STRING,
                  "via": enum(EXACT, WILDCARD)})
TLS_ENTRY = obj({
    "ts": TIMESTAMP, "level": STRING, "logger": STRING, "msg": NULLABLE_STRING,
    "domains": arr(STRING), "error": NULLABLE_STRING, "problem": NULLABLE_STRING,
    "attempt": NULLABLE_INTEGER, "retrying_in": NULLABLE_NUMBER,
    "remaining": NULLABLE_NUMBER, "challenge_type": NULLABLE_STRING,
})


def _project_view(entry: ProjectDomains) -> dict[str, Any]:
    return {"project": entry.project, "state": entry.state, "problem": entry.problem,
            "domains": [{"domain": d.name, "environment": d.environment,
                         "wildcard": d.wildcard} for d in entry.domains]}


def _indexed(index: list[ProjectDomains], paths: Any, name: str) -> ProjectDomains:
    """*name*'s entry: not_found for no such project, conflict for one
    that has never been deployed (it serves nothing yet)."""
    existing_project(paths, name)
    entry = project_entry(index, name)
    if entry is None:
        raise ActionError(ErrorCode.CONFLICT,
                          f"Project '{name}' is registered but not yet deployed, so it "
                          f"serves no domains.")
    return entry


def _domains_list(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    index = collect(ctx.paths)
    name = params.get("project")
    entries = index if name is None else [_indexed(index, ctx.paths, name)]
    return {"projects": [_project_view(e) for e in entries]}


def _unreadable_note(unreadable: list[str]) -> str:
    if not unreadable:
        return ""
    return (f" The domains of {', '.join(unreadable)} could not all be read "
            f"(domains.list says why), so this answer may be incomplete.")


def no_such_domain(domain: str, note: str = "") -> ActionError:
    return ActionError(ErrorCode.NOT_FOUND, f"No project on this box serves {domain}.{note}")


def _domain_lookup(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    index = collect(ctx.paths)
    domain = normalise(params["domain"])
    matches = lookup(index, domain)
    unreadable = unreadable_projects(index)
    if not matches:
        raise no_such_domain(domain, _unreadable_note(unreadable))
    if matches[0].via == WILDCARD and not wildcard_trusted(index):
        # One of those projects may serve it exactly, which beats the wildcard.
        raise ActionError(ErrorCode.CONFLICT,
                          f"{domain} matches only the wildcard host "
                          f"{matches[0].domain.name}, and the domains of "
                          f"{', '.join(unreadable)} could not all be read (domains.list says "
                          f"why); one of them may serve {domain} exactly, which would win. "
                          f"Fix those projects, then ask again.")
    return {"domain": domain, "unreadable": unreadable, "matches": [
        {"project": m.domain.project, "environment": m.domain.environment,
         "host": m.domain.name, "via": m.via} for m in matches]}


def _since_minutes(since: str) -> int:
    minutes = int(since[:-1]) * _MINUTES_PER[since[-1]]
    if minutes > TLS_SINCE_MAX_DAYS * 24 * 60:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          f"since may reach back at most {TLS_SINCE_MAX_DAYS} days "
                          f"({TLS_SINCE_MAX_DAYS}d); {since!r} is further.")
    if minutes == 0:
        raise ActionError(ErrorCode.INVALID_PARAMS, "since must be at least 1m.")
    return minutes


def _tls_log(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    since = params.get("since", TLS_SINCE_DEFAULT)
    minutes = _since_minutes(since)
    index = collect(ctx.paths)
    entry = _indexed(index, ctx.paths, name)
    if entry.problem is not None and not entry.domains:
        raise ActionError(ErrorCode.CONFLICT,
                          f"The domains of '{name}' cannot be read: {entry.problem}")
    domain = params.get("domain")
    if domain is not None:
        domain = normalise(domain)
        # Never says who does serve it: domain.lookup is the route for that.
        if not any(m.domain.project == name for m in lookup(index, domain)):
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              f"{domain} is not one of {name}'s domains.")
        if not serves(index, name, domain):
            raise ActionError(ErrorCode.CONFLICT,
                              f"{domain} reaches {name} only through its wildcard host, and "
                              f"another project's domains could not all be read (see: "
                              f"domains), so a project serving {domain} exactly cannot be "
                              f"ruled out. Ask with one of {name}'s own hosts, or fix that "
                              f"project first.")
    try:
        text = ctx.host.caddy_runtime_log(minutes)
    except DockerError as e:
        raise ActionError(ErrorCode.UNAVAILABLE,
                          f"Caddy's log could not be read: {e}") from e
    log = project_tls_log(text, entry, index, domain)
    return {"project": name, "domain": domain, "since": since, "entries": log.entries,
            "omitted": log.omitted, "filtered": log.filtered, "warning": _warning(entry, index)}


def _warning(entry: ProjectDomains, index: list[ProjectDomains]) -> str | None:
    """What the caller should know is missing from this log, or None."""
    notes = []
    if entry.problem is not None:
        notes.append(f"Some of {entry.project}'s domains are unknown, so their entries are "
                     f"not shown: {entry.problem}")
    if any(d.wildcard for d in entry.domains) and not wildcard_trusted(index, entry.project):
        notes.append("Another project's domains could not all be read, so handshakes for "
                     "names under this project's wildcard hosts are not shown.")
    return " ".join(notes) or None


DOMAINS_PARAMS = obj({"project": PROJECT_PARAM}, optional=("project",))
LOOKUP_RESULT = obj({
    "domain": STRING, "matches": arr(MATCH_VIEW),
    "unreadable": {**arr(STRING), "description": "Projects whose domains could not all "
                   "be read; one of them might also serve the domain."},
})
TLS_PARAMS = obj({
    "project": PROJECT_PARAM,
    "domain": {**DOMAIN_PARAM, "description": "Only entries about this one of the "
               "project's domains."},
    "since": {"type": "string", "pattern": "[0-9]{1,6}[mhd]",
              "description": f"How far back to read: 30m, 6h, 7d. Default "
                             f"{TLS_SINCE_DEFAULT}, at most {TLS_SINCE_MAX_DAYS}d."},
}, optional=("domain", "since"))
TLS_RESULT = obj({
    "project": STRING, "domain": NULLABLE_STRING, "since": STRING,
    "entries": arr(TLS_ENTRY),
    "omitted": {**INTEGER, "description": f"Older matching entries left out; at most "
                f"{ENTRIES_MAX} are returned."},
    "filtered": {**INTEGER, "description": "Log lines read that are not this project's "
                 "TLS entries (other projects, other loggers, no domain)."},
    "warning": {"type": ["string", "null"],
                "description": "Why some of the project's entries cannot be shown, or null."},
})

ACTIONS = (
    Action(
        name="domains.list", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Every domain this box serves, by project, production or staging.",
        params=DOMAINS_PARAMS, result=obj({"projects": arr(PROJECT_DOMAINS)}),
        handler=_domains_list, cli="domains", mcp=True,
    ),
    Action(
        name="domain.lookup", tier=Tier.OBSERVE, scope=SCOPE_FILTERED,
        summary="Which project serves a domain, exactly or through a wildcard host.",
        params=obj({"domain": DOMAIN_PARAM}), result=LOOKUP_RESULT,
        handler=_domain_lookup, cli="domain", mcp=True,
    ),
    Action(
        name="project.tls_log", tier=Tier.OBSERVE, scope=SCOPE_PROJECT,
        summary="Caddy's certificate log entries (obtain, renew, ACME) for one "
                "project's domains only.",
        params=TLS_PARAMS, result=TLS_RESULT, handler=_tls_log, cli="tls-log", mcp=True,
    ),
)
