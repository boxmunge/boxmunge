# SPDX-License-Identifier: Apache-2.0
"""The supply-chain decision verbs: approve, pin, unpin, skip-cooldown and
accept-drift.

Each verb parses its argv into its action's params and invokes the action
through the Invoker, as `job run` does, so the call is checked and audited
like any other: an operate decision is queued as a job and followed until it
ends; a supervisor_only one (skip-cooldown, accept-drift) runs inline, as
the supervisor account only. The deploy shell refuses those two forms
itself (shell.operator_only_reason, which reads the verb with verb_of).

Heavy imports stay inside the functions: the deploy shell imports this
module to read a verb.
"""
from __future__ import annotations

import shlex
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, NoReturn

from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.fs_nofollow import running_as_root

if TYPE_CHECKING:
    from boxmunge.api.principal import Principal
    from boxmunge.paths import BoxPaths

COMMAND = "supply-chain"
# The options that take a value: a value is never read as the verb.
VALUE_OPTIONS = frozenset({"--reason", "--digest"})


@dataclass(frozen=True)
class Verb:
    action: str
    params: Callable[[str, list[str]], dict[str, Any]]   # (verb, argv) -> params


def positionals(args: list[str]) -> list[int]:
    """The indices of a supply-chain argv's positional tokens: neither an
    option nor the value of one of VALUE_OPTIONS."""
    found, skip = [], False
    for index, token in enumerate(args):
        if skip:
            skip = False
        elif token in VALUE_OPTIONS:
            skip = True
        elif not token.startswith("-"):
            found.append(index)
    return found


def verb_of(args: list[str]) -> str | None:
    """The verb a supply-chain argv names (its first positional), or None."""
    named = positionals(args)
    return args[named[0]] if named and args[named[0]] in DECISION_VERBS else None


def _service_params(verb: str, args: list[str], *, service_required: bool,
                    options: frozenset[str] = frozenset(),
                    reason: bool = False) -> dict[str, Any]:
    parsed = parse_args(COMMAND, args, options=options,
                        min_positional=2 if service_required else 1, max_positional=2)
    params: dict[str, Any] = {"project": require_project_name(COMMAND, parsed.positional[0])}
    if len(parsed.positional) > 1:
        params["service"] = parsed.positional[1]
    if reason:
        if parsed.get("--reason") is None:
            usage_error(COMMAND, f"{verb} needs --reason <text>: it is recorded")
        params["reason"] = parsed.get("--reason")
    if parsed.get("--digest") is not None:
        params["digest"] = parsed.get("--digest")
    return params


def _pin(verb: str, args: list[str]) -> dict[str, Any]:
    return _service_params(verb, args, service_required=True,
                           options=frozenset({"--reason"}), reason=True)


def _unpin(verb: str, args: list[str]) -> dict[str, Any]:
    return _service_params(verb, args, service_required=True)


def _approve(verb: str, args: list[str]) -> dict[str, Any]:
    return _service_params(verb, args, service_required=False)


def _skip_cooldown(verb: str, args: list[str]) -> dict[str, Any]:
    return _service_params(verb, args, service_required=False, options=VALUE_OPTIONS,
                           reason=True)


def _accept_drift(verb: str, args: list[str]) -> dict[str, Any]:
    return _service_params(verb, args, service_required=False,
                           options=frozenset({"--reason"}), reason=True)


# In the order usage lists them.
DECISION_VERBS: dict[str, Verb] = {
    "approve": Verb("supply_chain.approve", _approve),
    "pin": Verb("supply_chain.pin", _pin),
    "unpin": Verb("supply_chain.unpin", _unpin),
    "skip-cooldown": Verb("supply_chain.skip_cooldown", _skip_cooldown),
    "accept-drift": Verb("supply_chain.accept_drift", _accept_drift),
}


def run_decision(name: str, params: dict[str, Any], paths: BoxPaths,
                 principal: Principal) -> int:
    """Invoke decision *name* as *principal*; follow its job to the end.
    Prints as `job run` does; returns the exit code."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.host import LiveHost
    from boxmunge.api.invoke import Invoker
    from boxmunge.api.result import ActionError
    from boxmunge.commands.job_cmd import _follow, _store
    from boxmunge.state import StateError
    registry = build_registry()
    invoker = Invoker(registry, paths, LiveHost(paths),
                      AuditLog(paths.audit_log, create=False), jobs=True)
    try:
        result = invoker.invoke(name, params, principal)
    except ActionError as e:
        print(f"ERROR: {e.code.value}: {e.message}", file=sys.stderr)
        for violation in (e.details or {}).get("violations", []):
            print(f"  - {violation}", file=sys.stderr)
        return 1
    if not result.job:
        print(f"{name} done (ran inline as the supervisor account; never queued)")
        return 0
    job_id = result.data["id"]
    print(f"job {job_id} queued", flush=True)
    try:
        return _follow(_store(paths, registry), job_id)
    except StateError as e:
        print(f"ERROR: {e}. The job itself is not affected; see it with: "
              f"boxmunge job show {job_id}", file=sys.stderr)
        return 1


def run_verb(verb: str, args: list[str]) -> NoReturn:
    """`supply-chain <verb> <args>` from the CLI, as the operator."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.principal import Principal
    from boxmunge.paths import BoxPaths
    spec = DECISION_VERBS[verb]
    params = spec.params(verb, args)
    root = running_as_root()
    if build_registry().get(spec.action).supervisor_only and not root:
        # invoke refuses it too; this names the command, not `job run`.
        print(f"ERROR: supply-chain {verb} is operator-only: run it as the supervisor "
              f"account: sudo boxmunge-server supply-chain {verb} "
              f"{' '.join(shlex.quote(a) for a in args)}", file=sys.stderr)
        sys.exit(1)
    principal = Principal.operator("supervisor" if root else "ssh")
    sys.exit(run_decision(spec.action, params, BoxPaths(), principal))
