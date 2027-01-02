# SPDX-License-Identifier: Apache-2.0
"""boxmunge domains / domain — which project serves which domain.

  domains [<project>] [--json]   every domain, its project, production or staging
  domain <name> [--json]         which project serves one domain

Both run the action API's domains.list and domain.lookup (action_call).
A project whose domains cannot all be read is listed with the reason, and
`domains` then exits 1.
"""
from __future__ import annotations

import json
import re
import sys
from typing import Any

from boxmunge.commands.action_call import call_action, fail, session_principal
from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.paths import BoxPaths


def domain_problems(listing: dict[str, Any]) -> list[str]:
    """One line per project whose domains are not all known."""
    return [f"{p['project']}: {p['state'].upper()}: {p['problem']}"
            for p in listing["projects"] if p["problem"] is not None]


def run_domains(paths: BoxPaths, project: str | None, *, as_json: bool) -> int:
    from boxmunge.api.result import ActionError
    params = {} if project is None else {"project": project}
    try:
        listing = call_action("domains.list", params, paths, session_principal(paths))
    except ActionError as e:
        fail(e)
    rows = [(d["domain"], p["project"], d["environment"]
             + (" (wildcard)" if d["wildcard"] else ""))
            for p in listing["projects"] for d in p["domains"]]
    problems = domain_problems(listing)
    if as_json:
        print(json.dumps(listing, indent=2))
    elif rows:
        width = max(len("DOMAIN"), *(len(r[0]) for r in rows))
        pwidth = max(len("PROJECT"), *(len(r[1]) for r in rows))
        print(f"{'DOMAIN':<{width}}  {'PROJECT':<{pwidth}}  ENVIRONMENT")
        for domain, name, environment in rows:
            print(f"{domain:<{width}}  {name:<{pwidth}}  {environment}")
    elif not problems:
        print("No project on this box serves a domain yet.")
    for problem in problems:
        print(f"WARNING: {problem}", file=sys.stderr)
    return 1 if problems else 0


def run_domain(paths: BoxPaths, domain: str, *, as_json: bool) -> int:
    from boxmunge.api.result import ActionError
    try:
        answer = call_action("domain.lookup", {"domain": domain}, paths, session_principal(paths))
    except ActionError as e:
        fail(e)
    if as_json:
        print(json.dumps(answer, indent=2))
    else:
        for m in answer["matches"]:
            via = f", through its wildcard host {m['host']}" if m["via"] == "wildcard" else ""
            print(f"{answer['domain']} is served by {m['project']} ({m['environment']}{via}).")
    if answer["unreadable"]:
        print(f"WARNING: the domains of {', '.join(answer['unreadable'])} could not all be "
              f"read (see: boxmunge domains), so this answer may be incomplete.",
              file=sys.stderr)
    return 0


def check_domain_argument(command: str, domain: str) -> str:
    from boxmunge.domain_index import DOMAIN_PATTERN
    if not re.fullmatch(DOMAIN_PATTERN, domain):
        usage_error(command, f"{domain!r} is not a domain name")
    return domain


def cmd_domains(args: list[str]) -> None:
    parsed = parse_args("domains", args, flags={"--json"}, max_positional=1)
    project = (require_project_name("domains", parsed.positional[0], paths=BoxPaths())
               if parsed.positional else None)
    sys.exit(run_domains(BoxPaths(), project, as_json=parsed.has("--json")))


def cmd_domain(args: list[str]) -> None:
    parsed = parse_args("domain", args, flags={"--json"}, min_positional=1, max_positional=1)
    domain = check_domain_argument("domain", parsed.positional[0])
    sys.exit(run_domain(BoxPaths(), domain, as_json=parsed.has("--json")))
