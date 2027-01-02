# SPDX-License-Identifier: Apache-2.0
"""boxmunge tls-log — one project's certificate entries from Caddy's log.

  tls-log <project> [--domain D] [--since DUR] [--json]

Runs the action API's project.tls_log (action_call): only entries whose
every domain is the project's, only allowlisted fields, and free text
withheld when it names another domain. See boxmunge.tls_log.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

from boxmunge.commands.action_call import call_action, fail, session_principal
from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.commands.domains_cmd import check_domain_argument
from boxmunge.paths import BoxPaths

SINCE_RE = re.compile(r"[0-9]{1,6}[mhd]")
_DETAILS = ("error", "problem", "challenge_type", "attempt", "retrying_in", "remaining")


def _line(entry: dict[str, Any]) -> str:
    details = [f"{key}={entry[key]}" for key in _DETAILS if entry[key] is not None]
    msg = entry["msg"] if entry["msg"] is not None else "(no message)"
    return (f"{entry['ts']}  {entry['level']:<5}  {entry['logger']}  "
            f"[{', '.join(entry['domains'])}]  {msg}"
            + "".join(f"\n    {d}" for d in details))


def _print_text(log: dict[str, Any], project: str) -> None:
    for entry in log["entries"]:
        print(_line(entry))
    scope = log["domain"] or f"{project}'s domains"
    shown = len(log["entries"])
    older = f" ({log['omitted']} older ones not shown)" if log["omitted"] else ""
    print(f"{shown} TLS entr{'y' if shown == 1 else 'ies'} for {scope} in the last "
          f"{log['since']}{older}; {log['filtered']} other log line(s) filtered out "
          f"(other projects' domains, other loggers, entries naming no domain).")


def run_tls_log(paths: BoxPaths, project: str, *, domain: str | None, since: str | None,
                as_json: bool) -> int:
    from boxmunge.api.result import ActionError
    params: dict[str, Any] = {"project": project}
    if domain is not None:
        params["domain"] = domain
    if since is not None:
        params["since"] = since
    try:
        log = call_action("project.tls_log", params, paths, session_principal(paths))
    except ActionError as e:
        fail(e)
    if as_json:
        print(json.dumps(log, indent=2))
    else:
        _print_text(log, project)
    if log["warning"] is not None:
        print(f"WARNING: {log['warning']}", file=sys.stderr)
    return 0


def cmd_tls_log(args: list[str]) -> None:
    parsed = parse_args("tls-log", args, flags={"--json"}, options={"--domain", "--since"},
                        min_positional=1, max_positional=1)
    project = require_project_name("tls-log", parsed.positional[0], paths=BoxPaths())
    domain = parsed.get("--domain")
    if domain is not None:
        check_domain_argument("tls-log", domain)
    since = parsed.get("--since")
    if since is not None and not SINCE_RE.fullmatch(since):
        usage_error("tls-log", f"--since takes a duration like 30m, 6h or 7d, got {since!r}")
    sys.exit(run_tls_log(BoxPaths(), project, domain=domain, since=since,
                         as_json=parsed.has("--json")))
