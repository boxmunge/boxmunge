# SPDX-License-Identifier: Apache-2.0
"""boxmunge identity: realms, members, invites and the owner's steps.

Deploy side (runs in the deploy shell): realms, status, invite, members,
disable, enable, reinvite, rotate-secret. Each runs its identity action
(action_call), which reaches the identity service through the root helper.

Owner's steps (reconcile, retire, prune, restore, offbox-adopt, keys-rotate,
brand clear, journal-quota, retry-start-up) run as root, as `sudo boxmunge-server identity ...`: they go
straight to the helper's code (identity_ensure) or the restore
(identity_restore). Usage is USAGE["identity"] in commands.usage.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Callable

from boxmunge.commands import identity_render as render
from boxmunge.commands.action_call import call_action, fail, session_principal
from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.fs_walk import running_as_root
from boxmunge.paths import BoxPaths

# The owner's steps; `brand` is `brand clear`. The deploy shell refuses these.
ROOT_SUBCOMMANDS = ("reconcile", "retire", "prune", "restore", "offbox-adopt", "keys-rotate", "brand",
                    "journal-quota", "retry-start-up")
TTL = "--ttl"


def _realm(arg: str) -> str:
    from boxmunge.identity.manifest import realm_name_problem
    problem = realm_name_problem(arg)
    if problem:
        usage_error("identity", f"realm: {problem}")
    return arg


def _user(arg: str) -> str:
    from boxmunge.identity.helper_args import USER_ID_RE
    if not USER_ID_RE.fullmatch(arg):
        usage_error("identity", f"{arg!r} is not a user id; use the id `identity members <realm>` shows, "
                    f"never an email address")
    return arg


def _ttl(value: str | None) -> dict[str, int]:
    from boxmunge.identity.helper_args import TTL_MAX, TTL_MIN, whole_number_in
    if value is None:
        return {}
    if not whole_number_in(value, TTL_MIN, TTL_MAX):
        usage_error("identity", f"--ttl must be a whole number of seconds from {TTL_MIN} to {TTL_MAX}")
    return {"ttl_seconds": int(value)}


def _roles(args: list[str]) -> tuple[list[str], list[str]]:
    """(the --role values, the other arguments)."""
    from boxmunge.identity.helper_args import ROLE_RE
    roles: list[str] = []
    rest: list[str] = []
    it = iter(args)
    for token in it:
        if token != "--role":
            rest.append(token)
            continue
        value = next(it, None)
        if value is None or not ROLE_RE.fullmatch(value):
            usage_error("identity", "--role needs a lowercase role name such as member")
        if value in roles:
            usage_error("identity", f"--role {value} is given twice")
        roles.append(value)
    return roles, rest


def _run(action: str, params: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    from boxmunge.api.result import ActionError
    try:
        return call_action(action, params, paths, session_principal(paths))
    except ActionError as e:
        fail(e)


def _print(lines: list[str]) -> None:
    for line in lines:
        print(line)


def _show(data: dict[str, Any], as_json: bool, lines: Callable[[], list[str]]) -> None:
    if as_json:
        print(json.dumps(data, indent=2))
    else:
        _print(lines())


def _realms(args: list[str], paths: BoxPaths) -> None:
    parsed = parse_args("identity", args, flags={"--json"})
    data = _run("identity.realms", {}, paths)
    _show(data, parsed.has("--json"), lambda: render.realms(data))


def _status(args: list[str], paths: BoxPaths) -> None:
    parsed = parse_args("identity", args, flags={"--json"}, min_positional=1, max_positional=1)
    project = require_project_name("identity", parsed.positional[0], paths=paths)
    data = _run("identity.status", {"project": project}, paths)
    _show(data, parsed.has("--json"), lambda: render.status(data))


def _members(args: list[str], paths: BoxPaths) -> None:
    parsed = parse_args("identity", args, flags={"--json"}, min_positional=1, max_positional=1)
    realm = _realm(parsed.positional[0])
    data = _run("identity.members", {"realm": realm}, paths)
    _show(data, parsed.has("--json"), lambda: render.members(data, realm))


def _invite(args: list[str], paths: BoxPaths) -> None:
    roles, rest = _roles(args)
    parsed = parse_args("identity", rest, flags={"--realm-admin"}, options={TTL},
                        min_positional=1, max_positional=1)
    params: dict[str, Any] = {"realm": _realm(parsed.positional[0]), **_ttl(parsed.get(TTL))}
    if roles:
        params["roles"] = roles
    if parsed.has("--realm-admin"):
        params["realm_admin"] = True
    _print(render.invite(_run("identity.invite", params, paths)))


def _member_verb(verb: str):
    def run(args: list[str], paths: BoxPaths) -> None:
        reinvite = verb == "reinvite"
        parsed = parse_args("identity", args, options={TTL} if reinvite else set(),
                            min_positional=2, max_positional=2)
        params = {"realm": _realm(parsed.positional[0]), "user_id": _user(parsed.positional[1])}
        if reinvite:
            params.update(_ttl(parsed.get(TTL)))
        data = _run(f"identity.{verb}", params, paths)
        _print(render.invite(data) if reinvite else render.member_changed(data, verb))
    return run


def _rotate_secret(args: list[str], paths: BoxPaths) -> None:
    parsed = parse_args("identity", args, flags={"--staging", "--revoke-previous", "--revoke-sessions"},
                        min_positional=1, max_positional=1)
    params: dict[str, Any] = {"project": require_project_name("identity", parsed.positional[0], paths=paths)}
    for flag in sorted(parsed.flags):
        params[flag[2:].replace("-", "_")] = True
    _print(render.rotated(_run("identity.rotate_secret", params, paths), paths))


DEPLOY_SUBCOMMANDS: dict[str, Callable[[list[str], BoxPaths], None]] = {
    "realms": _realms, "status": _status, "invite": _invite, "members": _members,
    "disable": _member_verb("disable"), "enable": _member_verb("enable"),
    "reinvite": _member_verb("reinvite"), "rotate-secret": _rotate_secret,
}


def _owner_step(sub: str, args: list[str]) -> None:
    """Run an owner's step in this process: it needs root (and is refused for deploy)."""
    shown = " ".join([sub, *args])
    if not running_as_root():
        print(f"ERROR: identity {sub} is the owner's step and runs as root. As the supervisor: "
              f"sudo boxmunge-server identity {shown}", file=sys.stderr)
        sys.exit(1)
    if sub == "restore":
        from boxmunge.commands.identity_restore import main as restore
        sys.exit(restore(args))
    if sub == "brand":
        if args[:1] != ["clear"]:
            usage_error("identity", "brand takes `clear <realm>`")
        sub, args = "brand-clear", args[1:]
    from boxmunge.commands.identity_ensure import main as helper
    sys.exit(helper([sub, *args]))


def cmd_identity(args: list[str]) -> None:
    if not args:
        usage_error("identity", "a subcommand is required")
    sub, rest = args[0], args[1:]
    if sub in ROOT_SUBCOMMANDS:
        _owner_step(sub, rest)
    elif sub in DEPLOY_SUBCOMMANDS:
        DEPLOY_SUBCOMMANDS[sub](rest, BoxPaths())
    else:
        usage_error("identity", f"unknown subcommand {sub!r}")
