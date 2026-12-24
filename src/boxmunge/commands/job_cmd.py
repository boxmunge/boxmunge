# SPDX-License-Identifier: Apache-2.0
"""The operator's job commands.

  job run <action> [<params-json>] [--detach]   queue a job action, then follow it
  job show <id> [--events] [--json]             one job's record (and its events)
  jobs [--project P] [--running] [--json]       recent jobs, newest first

`job run` goes through the action API's Invoker, so the call is checked and
audited like any other; the job runner (boxmunge-jobs.path) starts the worker.
Following polls the job's record and events every FOLLOW_POLL_SECONDS; Ctrl-C
stops following, never the job.
"""
from __future__ import annotations

import json
import re
import sys
import time
from functools import partial
from typing import TYPE_CHECKING, Any, NoReturn

from boxmunge.access import store
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name
from boxmunge.state import StateError
from boxmunge.terminal_text import escape_controls

if TYPE_CHECKING:
    from boxmunge.api.jobs import JobStore
    from boxmunge.api.principal import Principal
    from boxmunge.api.registry import Registry
    from boxmunge.api.result import ActionError

FOLLOW_POLL_SECONDS = 1
QUEUED_HINT_SECONDS = 30
QUEUED_HINT = (f"still queued after {QUEUED_HINT_SECONDS} s: is the job runner active? "
               f"systemctl status boxmunge-jobs.path")
EXIT_INTERRUPTED = 130
UNFINISHED = frozenset({"queued", "running"})
# Patched by tests, which run the worker inline in place of the runner.
_sleep = time.sleep
_monotonic = time.monotonic


def cmd_job(args: list[str]) -> None:
    if not args:
        usage_error("job", "job needs a subcommand: run or show")
    sub, rest = args[0], args[1:]
    if sub == "run":
        _job_run(rest)
    elif sub == "show":
        _job_show(rest)
    else:
        usage_error("job", f"unknown job subcommand {sub!r}: use run or show")


def cmd_jobs(args: list[str]) -> None:
    from boxmunge.api.actions.jobs import JOBS_LIMIT_DEFAULT
    parsed = parse_args("jobs", args, flags={"--running", "--json"}, options={"--project"})
    running = parsed.has("--running")
    paths = BoxPaths()
    project = parsed.get("--project")
    if project is not None:
        _require_registered(paths, project)
    listing = _store(paths).recent(project=project,
                                   limit=None if running else JOBS_LIMIT_DEFAULT)
    jobs = [j for j in listing.jobs if j["state"] in UNFINISHED] if running else listing.jobs
    show_jobs(jobs, listing.unreadable, running=running, as_json=parsed.has("--json"))


def show_jobs(jobs: list[dict[str, Any]], unreadable: list[dict[str, Any]], *, running: bool,
              as_json: bool) -> None:
    """Print the listing; exits 1 when a record of it could not be read."""
    if as_json:
        print(json.dumps({"jobs": jobs, "unreadable": unreadable}, indent=2))
    elif jobs:
        print(f"{'ID':<26}  {'STATE':<9}  {'ACTION':<24}  {'PROJECT':<20}  CREATED")
        for job in jobs:
            error = f"  ({escape_controls(str(job['error']['code']))})" if job["error"] else ""
            print(f"{job['id']:<26}  {job['state']:<9}  {escape_controls(str(job['action'])):<24}  "
                  f"{escape_controls(str(job['project'] or '-')):<20}  {job['created_at']}{error}")
    else:
        print("No queued or running jobs." if running else "No jobs.")
    for bad in unreadable:
        print(f"WARNING: job {bad['id']} cannot be read: {bad['problem']}", file=sys.stderr)
    if unreadable:
        sys.exit(1)


def _job_run(args: list[str]) -> None:
    from boxmunge.api.actions import build_registry
    from boxmunge.commands.action_call import session_principal
    parsed = parse_args("job", args, flags={"--detach"}, min_positional=1, max_positional=2)
    name = parsed.positional[0]
    params = _params(parsed.positional[1] if len(parsed.positional) > 1 else "{}")
    registry = build_registry()
    _require_job_action(registry, name)
    paths = BoxPaths()
    sys.exit(invoke_and_follow(name, params, paths, session_principal(paths), registry=registry,
                               detach=parsed.has("--detach")))


def invoke_and_follow(name: str, params: dict[str, Any], paths: BoxPaths,
                      principal: Principal, *, registry: Registry | None = None,
                      detach: bool = False, command: str | None = None) -> int:
    """Invoke job action *name* as *principal* through the Invoker, then
    follow its job to the end (unless *detach*); a supervisor_only action
    runs inline instead, never queued. Prints as `job run` does and returns
    the exit code. *command* is the command line the caller ran, for a
    supervisor_only refusal to name (default: the `job run` form)."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.host import LiveHost
    from boxmunge.api.invoke import Invoker
    from boxmunge.api.result import ActionError
    registry = build_registry() if registry is None else registry
    invoker = Invoker(registry, paths, LiveHost(paths),
                      AuditLog(paths.audit_log, create=False), jobs=True,
                      access=partial(store.load_view, paths))
    try:
        result = invoker.invoke(name, params, principal, command=command)
    except ActionError as e:
        _print_refusal(e)
        return 1
    except KeyboardInterrupt:
        print(f"\ninterrupted before {name} was confirmed queued; see whether it was with: "
              f"boxmunge jobs --running", file=sys.stderr)
        return EXIT_INTERRUPTED
    if not result.job:
        if not registry.get(name).supervisor_only:
            raise AssertionError(f"{name} ran inline although its action is a job")
        # A supervisor-only action is never queued: it ran here, its output
        # above, under the project lock its job would take.
        print(f"{name} done (ran inline as the supervisor account; never queued)")
        return 0
    job_id = result.data["id"]
    print(f"job {job_id} queued", flush=True)
    if detach:
        print(f"follow it with: boxmunge job show {job_id} --events")
        return 0
    try:
        return _follow(_store(paths, registry), job_id)
    except StateError as e:
        print(f"ERROR: {e}. The job itself is not affected; see it with: "
              f"boxmunge job show {job_id}", file=sys.stderr)
        return 1


def parse_job_show(args: list[str]) -> tuple[str, bool, bool]:
    """`job show`'s id, --events and --json; a usage error exits."""
    from boxmunge.api.jobs import JOB_ID_PATTERN
    parsed = parse_args("job", args, flags={"--events", "--json"},
                        min_positional=1, max_positional=1)
    job_id = parsed.positional[0]
    if not re.fullmatch(JOB_ID_PATTERN, job_id):
        usage_error("job", f"{job_id!r} is not a job id (26 characters, a ULID)")
    return job_id, parsed.has("--events"), parsed.has("--json")


def _job_show(args: list[str]) -> None:
    job_id, with_events, as_json = parse_job_show(args)
    store = _store(BoxPaths())
    try:
        record = store.get(job_id)
        if record is None:
            _fail(f"no job {job_id}. List recent jobs with: boxmunge jobs")
        events = store.events(job_id) if with_events else None
    except StateError as e:
        _fail(str(e))
    show_job(record, events, as_json=as_json)


def show_job(record: dict[str, Any], events: list[dict[str, Any]] | None, *, as_json: bool) -> None:
    """Print one job's record. A project key's record names no principal."""
    if as_json:
        shown: Any = record if events is None else {"job": record, "events": events}
        print(json.dumps(shown, indent=2))
        return
    print(f"job {record['id']}  {escape_controls(str(record['action']))}  {record['state']}")
    for label, key in (("project", "project"), ("principal", "principal"),
                       ("params", "params"), ("created", "created_at"),
                       ("started", "started_at"), ("finished", "finished_at")):
        if key not in record:
            continue
        shown_value = record[key] if record[key] is not None else "-"
        print(f"  {label + ':':<11}{escape_controls(str(shown_value))}")
    if record["error"]:
        print(f"  {'error:':<11}{_error_text(record['error'])}")
    if record["result"] is not None:
        print(f"  {'result:':<11}{json.dumps(record['result'])}")
    if events is not None:
        print("events:")
        for event in events:
            line = _event_line(event)
            if line is not None:
                print(f"  {event['ts']}  {line}")


def _follow(store: JobStore, job_id: str) -> int:
    """Print the job's events as they come until it is terminal; its exit code."""
    seq, hinted, began = 0, False, _monotonic()
    try:
        while True:
            # The record is read before the events: a worker writes every
            # log event before it finishes the record, so none is missed.
            record = store.get(job_id)
            if record is None:
                _fail(f"job {job_id} disappeared while it was followed. This is a "
                      f"boxmunge bug; please report it.")
            for event in store.events(job_id, after=seq):
                seq = event["seq"]
                line = _event_line(event)
                if line is not None:
                    print(line, flush=True)
            if record["state"] not in UNFINISHED:
                return _concluded(record)
            if (record["state"] == "queued" and not hinted
                    and _monotonic() - began >= QUEUED_HINT_SECONDS):
                print(_queued_hint(store, record), file=sys.stderr, flush=True)
                hinted = True
            _sleep(FOLLOW_POLL_SECONDS)
    except KeyboardInterrupt:
        print(f"\nthe job keeps running; follow it with: boxmunge job show {job_id} --events",
              file=sys.stderr)
        return EXIT_INTERRUPTED


def _queued_hint(store: JobStore, record: dict[str, Any]) -> str:
    """Why the job is likely still queued: a job of its project is running
    (the runner runs a project's jobs one at a time), every runner slot is
    busy, or, with nothing running, the runner itself may be down."""
    from boxmunge.api.job_runner import MAX_CONCURRENT_JOBS, REHEARSALS, lane
    running = [j for j in store.recent(limit=None).jobs if j["state"] == "running"]
    head = f"still queued after {QUEUED_HINT_SECONDS} s: waiting for"
    for job in running:
        if record["project"] is not None and lane(job) == lane(record):
            return f"{head} job {job['id']} ({job['action']}) on {job['project']} to finish"
    running = [j for j in running if lane(j) != REHEARSALS]
    if len(running) >= MAX_CONCURRENT_JOBS and lane(record) != REHEARSALS:
        return (f"{head} one of the {len(running)} running jobs to finish "
                f"(boxmunge jobs --running)")
    return QUEUED_HINT


def _concluded(record: dict[str, Any]) -> int:
    if record["state"] == "succeeded":
        print(f"job {record['id']} succeeded")
        if record["result"] is not None:
            print(f"result: {json.dumps(record['result'])}")
        return 0
    error = record["error"]
    print(f"ERROR: {_error_text(error)}", file=sys.stderr)
    return 1


def _error_text(error: dict[str, str]) -> str:
    return escape_controls(f"{error['code']}: {error['message']}")


def _event_line(event: dict[str, Any]) -> str | None:
    """How an event reads to the operator, on one line with its control
    characters escaped (captured output, a deploy-writable file); None for
    terminal state events, which the follower reports from the record."""
    if event["type"] == "log":
        return escape_controls(event["message"])
    if event["type"] == "step":
        text = f"[{event['step']}] {event['status']}"
        return escape_controls(f"{text}: {event['message']}" if "message" in event else text)
    if event["state"] in UNFINISHED:
        return f"-- {event['state']}"
    return None


def _params(text: str) -> dict[str, Any]:
    try:
        params = json.loads(text)
    except ValueError as e:
        if "{" in text and '"' not in text:
            usage_error("job", f"the params {text!r} lost their double quotes: a second shell "
                               f"took them off, most likely a one-shot ssh call, which runs "
                               f"the command through the deploy shell's own parsing. Quote "
                               f"the whole command: ssh deploy@<host> \"job run <action> "
                               f"'{{\\\"project\\\":\\\"myapp\\\"}}'\", or type it in an "
                               f"interactive session (ssh deploy@<host>).")
        usage_error("job", f"the params are not JSON ({e}); give one JSON object, "
                           f"e.g. '{{\"project\":\"myapp\"}}'")
    if not isinstance(params, dict):
        usage_error("job", "the params must be a JSON object, e.g. '{\"project\":\"myapp\"}'")
    return params


def _require_job_action(registry: Registry, name: str) -> None:
    jobs = ", ".join(a.name for a in registry.actions() if a.job)
    known = {a.name: a for a in registry.actions()}
    if name not in known:
        usage_error("job", f"unknown action {name!r}. Job actions: {jobs}")
    if not known[name].job:
        usage_error("job", f"{name} does not run as a job. Job actions: {jobs}")


def _require_registered(paths: BoxPaths, project: str) -> None:
    from boxmunge.project_registry import ProjectRegistryError, is_registered
    try:
        validate_project_name(project, paths=paths)
    except InvalidProjectName as e:
        usage_error("jobs", str(e))
    try:
        registered = is_registered(project, paths)
    except ProjectRegistryError as e:
        _fail(str(e))
    if not registered:
        _fail(f"no project {project!r} is registered on this server. "
              f"See the registered projects with: boxmunge project-list")


def _store(paths: BoxPaths, registry: Registry | None = None) -> JobStore:
    """The job reader; it checks a job's result against *registry* (the
    full one by default)."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.jobs import JobStore
    actions = (build_registry() if registry is None else registry).actions()
    results = {a.name: a.result for a in actions}
    return JobStore(paths, result_schemas=results.get)


def _print_refusal(error: ActionError) -> None:
    print(f"ERROR: {error.code.value}: {error.message}", file=sys.stderr)
    for violation in (error.details or {}).get("violations", []):
        print(f"  - {violation}", file=sys.stderr)


def _fail(message: str) -> NoReturn:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)
