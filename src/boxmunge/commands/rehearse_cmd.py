# SPDX-License-Identifier: Apache-2.0
"""boxmunge rehearse: restore a project's off-site backup into a separate
copy, check it, record what it showed and remove the copy."""
from __future__ import annotations

import sys
from typing import Any

from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.config import ConfigError
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths
from boxmunge.recovery import FAILED, MISSING, PASSED, UnknownSnapshot, evidence, switch
from boxmunge.recovery.run import COMPONENT, rehearse
from boxmunge.recovery.schedule import run_scheduled
from boxmunge.state import StateError

EX_TEMPFAIL = 75   # nothing was shown about the backup, either way
_WORDS = {"pass": "ok", "fail": "FAILED", "could_not_run": "could not run"}


def exit_code(outcome: str) -> int:
    if outcome == PASSED:
        return 0
    return 1 if outcome in (FAILED, MISSING) else EX_TEMPFAIL


def _outcome(last: dict[str, Any]) -> str:
    return last["outcome"].replace("_", " ").upper()


def show(project: str, last: dict[str, Any]) -> None:
    for check in last.get("checks", []):
        detail = f": {check['detail']}" if check["detail"] else ""
        print(f"  {check['name']}: {_WORDS[check['result']]}{detail}")
    print(f"{_outcome(last)}: {project}: {last['reason']}")
    if last["outcome"] == PASSED:
        for limit in last["limitations"]:
            print(f"  not shown: {limit}")


def run_rehearse(project: str, paths: BoxPaths, snapshot: str | None = None) -> int:
    if not paths.project_manifest(project).exists():
        print(f"ERROR: {project} is not a deployed project here", file=sys.stderr)
        return 2
    try:
        record = rehearse(paths, project, evidence.MANUAL, snapshot=snapshot)
    except evidence.AlreadyRunning as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return EX_TEMPFAIL
    except UnknownSnapshot as e:
        print(f"ERROR: {e}; nothing was run", file=sys.stderr)
        return 2
    except (StateError, OSError) as e:
        print(f"ERROR: the rehearsal could not be recorded: {e}", file=sys.stderr)
        return 1
    show(project, record["last"])
    return exit_code(record["last"]["outcome"])


def _scheduled(paths: BoxPaths) -> int:
    """The timer's run: 0 for every result that was recorded. What it came to
    is for health and the alert, not for systemd."""
    try:
        record = run_scheduled(paths)
    except evidence.AlreadyRunning as e:
        print(f"rehearse: {e}")
        return 0
    except (ConfigError, StateError, OSError) as e:
        print(f"ERROR: rehearse: {e}", file=sys.stderr)
        log_error(COMPONENT, f"Weekly rehearsal not run: {e}", paths)
        return 1
    if record is not None:
        print(f"{_outcome(record['last'])}: {record['last']['reason']}")
    return 0


def _schedule(paths: BoxPaths, words: list[str]) -> int:
    """`words`: nothing, on or off, or either with a project."""
    if len(words) == 2 and not paths.project_manifest(words[1]).exists():
        print(f"ERROR: {words[1]} is not a deployed project here", file=sys.stderr)
        return 2
    try:
        if len(words) == 2:
            switch.set_project(paths, words[1], words[0] == "on")
        elif words:
            switch.set_box(paths, words[0] == "on")
        on, left_out = switch.load(paths).on, evidence.left_out(paths)
        turns, damaged = evidence.rotation(paths)
    except (StateError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"The weekly rehearsal is {'on' if on else 'off'}.")
    if left_out:
        print(f"  off for: {', '.join(left_out)}")
    for project, error in damaged.items():
        print(f"  {project} has no turn: {error}")
    if on and turns:
        print(f"  one project a week, next: {', '.join(turns)}")
    elif on and not damaged:
        print("  it starts once a project has a backup off-site" if not left_out
              else "  no other project has a backup off-site")
    return 0


def cmd_rehearse(args: list[str]) -> None:
    """CLI entry point."""
    parsed = parse_args("rehearse", args, flags={"--scheduled"}, options={"--snapshot"},
                        max_positional=3)
    paths = BoxPaths()
    words = list(parsed.positional)
    snapshot = parsed.options.get("--snapshot")
    if "--scheduled" in parsed.flags:
        if words or snapshot:
            usage_error("rehearse", "--scheduled takes nothing else")
        sys.exit(_scheduled(paths))
    if words[:1] == ["schedule"] and (len(words) == 1 or words[1] in ("on", "off")):
        if snapshot:
            usage_error("rehearse", "schedule takes no --snapshot")
        if len(words) == 3:
            require_project_name("rehearse", words[2], paths=paths)
        sys.exit(_schedule(paths, words[1:]))
    if len(words) != 1:
        usage_error("rehearse", "give one project, or schedule [on|off [<project>]]")
    sys.exit(run_rehearse(require_project_name("rehearse", words[0], paths=paths), paths, snapshot))
