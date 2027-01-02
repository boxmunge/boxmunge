# SPDX-License-Identifier: Apache-2.0
"""The commands that list several projects, as a project key sees them.

Each view takes the call the check allowed (access/command_scope.py) and shows
the key's projects only, in the command's own form. Another project's item
answers as one that does not exist, and a fault that may name another project
is told in general words here and in full in the box's log.

A form whose command already narrows itself through the action API is in
NARROWED instead, and runs as it does for the owner.
"""
from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from boxmunge.access import caller, store
from boxmunge.access.command_scope import Call
from boxmunge.commands.argv import parse_args
from boxmunge.name_clash import full_error
from boxmunge.paths import BoxPaths

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.commands.log_cmd import LogRead

UNREADABLE = "Part of the box's own state could not be read. Ask the box's owner to look at the box's log."


def _names(call: Call) -> list[str]:
    """The projects this call is about: the one it names, else all of the key's."""
    return [call.project] if call.project is not None else sorted(call.projects)


def _action(name: str, params: dict[str, Any], session: SessionIdentity, paths: BoxPaths) -> dict[str, Any]:
    """The action's answer for this session; its refusal is printed and exits."""
    from boxmunge.api.result import ActionError
    from boxmunge.commands.action_call import call_action, fail
    try:
        return call_action(name, params, paths, session.principal_for_api())
    except ActionError as exc:
        fail(exc)


def _status(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.status import run_status
    parsed = parse_args("status", args, flags={"--json"})
    return run_status(paths, as_json=parsed.has("--json"), projects=tuple(_names(call)))


def _project_list(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.project_cmd import print_projects
    parsed = parse_args("project-list", args, flags={"--json"})
    return 0 if print_projects(_names(call), paths, parsed.has("--json")) else 1


def read_log(session: SessionIdentity, call: Call, paths: BoxPaths, *, tail: int | None,
             **filters: str | None) -> LogRead:
    """The operational log's entries of the call's projects, oldest first. As in
    the action API, entries from before a project was enrolled are not the key's."""
    from boxmunge.access.ids import parse_time
    from boxmunge.api.project_scope import Access
    from boxmunge.commands.log_cmd import LogRead, query_log
    rows = store.load_view(paths).access.projects
    names = [name for name in _names(call) if name in rows and rows[name].id == session.projects[name]]
    access = Access(enrolled={name: parse_time(rows[name].enrolled_at) for name in names})
    entries, torn = [], set()
    for name in names:
        # Without a tail, so that entries from before the enrolment never use it up.
        read = query_log(paths, project=name, tail=None, **filters)
        torn.update(read.torn)
        for entry in read.entries:
            try:
                shown = access.covers(name, entry["ts"])
            except (KeyError, TypeError, ValueError, OSError) as exc:
                torn.add(f"an entry of {name} has no usable time: {exc}")
                continue
            if shown:
                entries.append(entry)
    entries.sort(key=lambda entry: entry["ts"])
    if tail is not None:
        entries = entries[-tail:] if tail > 0 else []
    for line in sorted(torn):
        caller.log_for_owner(paths, f"a line of the log was left out of a project key's view: {line}")
    return LogRead(entries, [f"{len(torn)} line(s) of the box's log could not be read, so entries may be missing. "
                             "Ask the box's owner to run: boxmunge log"] if torn else [])


def _log(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.log_cmd import parse_log, show_log
    asked = parse_log(args, paths)
    read = read_log(session, call, paths, tail=asked["tail"], component=asked["component"],
                    level=asked["level"], since=asked["since"])
    return show_log(paths, read, project=call.project, tail=asked["tail"], as_json=asked["as_json"],
                    containers=asked["containers"])


def _jobs(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.api.actions.jobs import JOBS_LIMIT_MAX
    from boxmunge.commands.job_cmd import UNFINISHED, show_jobs
    parsed = parse_args("jobs", args, flags={"--running", "--json"}, options={"--project"})
    running = parsed.has("--running")
    params: dict[str, Any] = {} if call.project is None else {"project": call.project}
    if running:
        params["limit"] = JOBS_LIMIT_MAX
    jobs = _action("jobs.list", params, session, paths)["jobs"]
    if running:
        jobs = [job for job in jobs if job["state"] in UNFINISHED]
    show_jobs(jobs, [], running=running, as_json=parsed.has("--json"))
    return 0


def _job_show(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.job_cmd import parse_job_show, show_job
    job_id, with_events, as_json = parse_job_show(args[1:])
    record = _action("job.get", {"id": job_id}, session, paths)
    events = _action("job.events", {"id": job_id}, session, paths)["events"] if with_events else None
    show_job(record, events, as_json=as_json)
    return 0


def _report(rows: list[dict[str, Any]], key: str) -> int:
    for row in rows:
        print(f"ERROR: {row[key] or 'box'}: {row['error']}", file=sys.stderr)
    return 1 if rows else 0


def _security(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int | None:
    from boxmunge.commands.security_views import format_fleet_json, format_fleet_text
    if call.project is not None:
        return None
    parsed = parse_args("security", args, flags={"--json"})
    summary = _action("security.summary", {}, session, paths)
    held = summary["held_by_breaker"]
    shown = {**summary, "held_by_breaker": {row["project"]: row["cves"] for row in held["projects"]}
             or ({"error": [held["error"]]} if held["error"] else {})}
    print(format_fleet_json(shown) if parsed.has("--json") else format_fleet_text(shown))
    return _report(summary["unreadable"], "project")


def _supply_chain(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int | None:
    from boxmunge.supply_chain.views_text import format_text, tier_line
    if call.project is not None:
        return None
    parsed = parse_args("supply-chain", args, flags={"--json"})
    view = _action("supply_chain.summary", {}, session, paths)
    if parsed.has("--json"):
        print(json.dumps(view, indent=2, sort_keys=True))
    else:
        print(format_text(view["targets"]))
        if view["counts"] is not None:
            print(f"\nTiers: {tier_line(view['counts'])}")
    return _report(view["unreadable"], "target")


def _inbox(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.inbox_cmd import collect_inbox, run_inbox_list
    parsed = parse_args("inbox", args, flags={"--json"}, max_positional=1)
    if parsed.has("--json"):
        print(json.dumps({"bundles": collect_inbox(paths, call.project, call.projects)}))
        return 0
    return run_inbox_list(paths, call.project, call.projects)


def _inbox_clean(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int:
    from boxmunge.commands.inbox_cmd import run_inbox_clean
    parsed = parse_args("inbox", args[1:], flags={"--yes"}, max_positional=1)
    return run_inbox_clean(paths, call.project, yes=parsed.has("--yes"), within=call.projects)


# A view returns the exit code, or None when the command itself answers: the
# call names one project, which the check has allowed.
View = Callable[["SessionIdentity", Call, list[str], BoxPaths], "int | None"]
VIEWS: Mapping[str, View] = MappingProxyType({
    "status": _status, "project-list": _project_list, "log": _log, "jobs": _jobs, "job show": _job_show,
    "security": _security, "supply-chain": _supply_chain, "inbox": _inbox, "inbox clean": _inbox_clean,
})
# The commands that call a filtered action as the session's principal.
NARROWED = frozenset({"domains", "domain"})


def run_view(session: SessionIdentity, call: Call, args: list[str], paths: BoxPaths) -> int | None:
    """The exit code of the call's view, or None when the command runs itself."""
    if call.form in NARROWED:
        return None
    try:
        return VIEWS[call.form](session, call, args, paths)
    except SystemExit as stop:      # a usage error or an action's refusal, printed already
        return stop.code if isinstance(stop.code, int) else 1
    except Exception as exc:  # noqa: BLE001 - the text may quote another project's files
        caller.log_for_owner(paths, f"{call.form} for {session.principal} failed: "
                             f"{type(exc).__name__}: {full_error(exc)}")
        print(f"ERROR: {call.form}: {UNREADABLE}", file=sys.stderr)
        return 1
