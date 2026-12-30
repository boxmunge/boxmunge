# SPDX-License-Identifier: Apache-2.0
"""boxmunge supply-chain: each service's protection tier, approved digest
and soak state.

    boxmunge supply-chain [--json]              Caddy and every project
    boxmunge supply-chain <project> [--json]    One project
    boxmunge supply-chain <verb> ...            A decision (supply_chain_decide)
    boxmunge-server supply-chain caddy-revert   Root: Caddy back on its previous digest

`--json` prints the supply_chain.summary / supply_chain.project action
result. Usage is USAGE["supply-chain"] in commands.usage.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.commands.supply_chain_decide import DECISION_VERBS, positionals, run_verb
from boxmunge.fleet import PROJECT_INPUT_ERRORS, report_project_failure
from boxmunge.paths import BoxPaths, validate_project_name
from boxmunge.supply_chain.views import (
    CADDY, cooldown_warning, fleet_view, load_supply_chain_config, project_view,
)
from boxmunge.supply_chain.views_text import format_text, tier_line


def _print(view: dict, targets: list[dict], as_json: bool) -> None:
    print(json.dumps(view, indent=2, sort_keys=True) if as_json else format_text(targets))


def _warn_ignored_cooldowns(paths: BoxPaths, projects: list[str]) -> None:
    """Once per project: a manifest cooldown below the host's is ignored."""
    if not projects:
        return
    config = load_supply_chain_config(paths)
    for project in projects:
        warning = cooldown_warning(paths, project, config)
        if warning:
            print(f"WARNING: {warning}", file=sys.stderr)


def run_view(paths: BoxPaths, project: str | None, as_json: bool) -> int:
    now = datetime.now(timezone.utc)
    if project is not None:
        try:
            validate_project_name(project, paths=paths)
            if not paths.project_manifest(project).exists():
                print(f"ERROR: project {project!r} is not deployed (no "
                      f"{paths.project_manifest(project)})", file=sys.stderr)
                return 1
            view = project_view(paths, project, now)
            _warn_ignored_cooldowns(paths, [project])
        except PROJECT_INPUT_ERRORS as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        _print(view, [view], as_json)
        return 0
    try:
        view = fleet_view(paths, now)
    except PROJECT_INPUT_ERRORS as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    _warn_ignored_cooldowns(paths, [t["target"] for t in view["targets"] if t["target"] != CADDY])
    _print(view, view["targets"], as_json)
    if not as_json and view["counts"] is not None:
        print(f"\nTiers: {tier_line(view['counts'])}")
    for item in view["unreadable"]:
        report_project_failure("supply-chain", item["target"] or "box",
                               RuntimeError(item["error"]), paths)
    return 1 if view["unreadable"] else 0


def run_caddy_revert(args: list[str]) -> int:
    """Root only: Caddy back on its previous approved digest (supply_chain.caddy_revert)."""
    from boxmunge.fs_walk import running_as_root
    from boxmunge.log import log_error
    from boxmunge.state import StateError
    from boxmunge.supply_chain.caddy_revert import COMMAND, VERB, revert
    parse_args("supply-chain", args, max_positional=0)
    if not running_as_root():
        print(f"ERROR: supply-chain {VERB} changes what Caddy runs, which only the supervisor does. "
              f"Run: {COMMAND}", file=sys.stderr)
        return 1
    paths = BoxPaths()
    try:
        lines = revert(paths)
    except (StateError, OSError) as e:
        message = f"The Caddy revert did not finish: {e}"
        log_error("supply-chain", message, paths)
        print(f"ERROR: {message}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


def cmd_supply_chain(args: list[str]) -> None:
    from boxmunge.supply_chain.caddy_revert import VERB as CADDY_REVERT
    named = positionals(args)
    first = args[named[0]] if named else None
    if first == CADDY_REVERT:
        sys.exit(run_caddy_revert([a for i, a in enumerate(args) if i != named[0]]))
    if first in DECISION_VERBS:
        run_verb(first, args[:named[0]] + args[named[0] + 1:])
    if len(named) > 1:
        usage_error("supply-chain", f"unknown supply-chain verb {first!r}: the verbs are "
                                    f"{', '.join(DECISION_VERBS)}")
    parsed = parse_args("supply-chain", args, flags={"--json"}, max_positional=1)
    project = parsed.positional[0] if parsed.positional else None
    sys.exit(run_view(BoxPaths(), project, parsed.has("--json")))
