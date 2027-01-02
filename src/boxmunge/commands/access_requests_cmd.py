# SPDX-License-Identifier: Apache-2.0
"""access whoami | request | requests: what any key may do, for itself.

Text that a key holder chose is printed in quotation marks, on one line and
without control characters (request_kinds.Quoted).
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from boxmunge import access_client
from boxmunge.access import approving, asking, request_kinds, store
from boxmunge.access.request_kinds import Quoted
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fs_walk import running_as_root
from boxmunge.terminal_text import escape_controls

COMMAND = "access"
# What each kind of request takes besides its target.
_NEEDS = {"key": {"--label", "--public-key"}, "project": set(), "plugin": {"--project", "--level"}}
_TAKES = {"key": {"--observe", "--expires"}, "project": {"--observe", "--expires"}, "plugin": set()}
SCOPED = ("A project key is scoped for every request the key makes: the restricted shell, MCP and the action API "
          "each check its project on the server. It cannot run a host hook, change the project's governed policy, "
          "or act on another project, even if it names one.")
SECRETS = "Each time this key reads a secret, or tries to, the box's audit log records who, which secret and when."


def whoami(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--json"})
    actor = access_client.caller(paths)
    seen = asking.whoami(store.load_view(paths), actor, store.now())
    if parsed.has("--json"):
        print(json.dumps(seen, indent=2))
        return
    who = "the supervisor account, which acts as the owner" if actor.supervisor else (
        "the owner" if actor.owner else f"project key holder {Quoted.of(seen['label'])}")
    print(f"You are {who}.")
    for holder in seen["holders"] or [seen]:
        print()
        _holder(holder, seen["key"])
    if not actor.owner:
        for preset in sorted({grant["preset"] for grant in seen["projects"]}):
            print(f"\nWhat {preset} allows. {request_kinds.NOT_EVERY_COMMAND}")
            for name, words in request_kinds.preset_words(preset):
                print(f"  {name}: {words}")
        print(f"\n{SCOPED}\n{SECRETS}")
    for note in seen["notices"]:
        print(f"NOTE: {escape_controls(note)}")


def _end(row: dict[str, Any]) -> str:
    return f", until {row['expires_at']}" if row["expires_at"] else ""


def _holder(holder: dict[str, Any], mine: str | None) -> None:
    print(f"{holder['type'].replace('_', ' ')} {Quoted.of(holder['label'])}  {holder['principal']}")
    if holder["type"] == "owner":
        print("  projects: all")
    elif not holder["projects"]:
        print("  projects: none in force")
    for grant in holder["projects"]:
        print(f"  project {grant['project']}: {grant['preset']}{_end(grant)}  {grant['id']}")
    for key in holder["keys"]:
        state = "" if key["usable"] else ", cannot be used"
        print(f"  key {Quoted.of(key['label'])}: {key['fingerprint']}{_end(key)}{state}  {key['id']}"
              + ("  (this one)" if key["id"] == mine else ""))


def request(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--observe"}, max_positional=2, options={
        "--label", "--public-key", "--expires", "--project", "--level"})
    if len(parsed.positional) != 2 or parsed.positional[0] not in _NEEDS:
        usage_error(COMMAND, "ask for one of: key <project>, project <project>, plugin <plugin>")
    change, target = parsed.positional
    given = options_given(parsed)
    if problem := misfit(change, given):
        usage_error(COMMAND, problem)
    row = access_client.request(paths, access_client.caller(paths), change, request_values(change, target, given))
    print(f"Request {row['id']}: {row['next']}")


# --- the same request, from the command or the MCP tool: options by name -------

def options_given(parsed) -> dict[str, Any]:
    return {**parsed.options, **dict.fromkeys(parsed.flags, True)}


def misfit(change: str, given: Mapping[str, Any]) -> str | None:
    """Which option this kind of request lacks, or does not take."""
    if missing := _NEEDS[change] - given.keys():
        return f"access request {change} needs {', '.join(sorted(missing))}"
    if extra := given.keys() - _NEEDS[change] - _TAKES[change]:
        return f"access request {change} does not take {', '.join(sorted(extra))}"
    return None


def request_values(change: str, target: str, given: Mapping[str, Any]) -> dict[str, Any]:
    if change == "plugin":
        return {"plugin": target, "project": given["--project"], "level": request_kinds.level(given["--level"])}
    return preset_values(target, given) | (key_values(given) if change == "key" else {})


def preset_values(project: str, given: Mapping[str, Any]) -> dict[str, Any]:
    return {"project": project, "preset": "observe" if given.get("--observe") else "maintain",
            "expires_at": request_kinds.expiry(given.get("--expires"), store.now())}


def key_values(given: Mapping[str, Any]) -> dict[str, Any]:
    return {"label": request_kinds.label(given["--label"]),
            "public_key": request_kinds.public_key(given["--public-key"]).line}


def requests(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--json"})
    actor = access_client.caller(paths)
    if running_as_root():
        approving.settle(paths)
    rows = asking.seen(paths, actor)
    if parsed.has("--json"):
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("There are no requests.")
    for row in rows:
        print(f"{row['id']}  {row['asked_at']}  {_change(row['change'])}\n  {row['next']}")


def _change(change: dict[str, Any]) -> str:
    if change["change"] == "plugin":
        return f"plugin {change['plugin']} on {change['project']}: {change['level']}"
    what = f"new key {Quoted.of(change['label'])}" if change["change"] == "key" else "access"
    return f"{what} to {change['project']}: {change['preset']}{_end(change)}"


VERBS = {"whoami": whoami, "request": request, "requests": requests}
