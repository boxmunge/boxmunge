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


def _split(args: list[str]) -> tuple[list[int], list[str]]:
    """(indices of the positional tokens, the option tokens) of a
    supply-chain argv. The value after one of VALUE_OPTIONS is neither,
    as parse_args reads it."""
    found, options, skip = [], [], False
    for index, token in enumerate(args):
        if skip:
            skip = False
        elif token.startswith("-"):
            options.append(token)
            skip = token in VALUE_OPTIONS
        else:
            found.append(index)
    return found, options


def positionals(args: list[str]) -> list[int]:
    """The indices of a supply-chain argv's positional tokens."""
    return _split(args)[0]


def options(args: list[str]) -> list[str]:
    """A supply-chain argv's option tokens (not the values they take)."""
    return _split(args)[1]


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
                 principal: Principal, command: str | None = None) -> int:
    """Invoke decision *name* as *principal* and follow its job to the end,
    as `job run` does (job_cmd.invoke_and_follow); the exit code. *command*
    is the CLI form, which a supervisor_only refusal names."""
    from boxmunge.commands.job_cmd import invoke_and_follow
    return invoke_and_follow(name, params, paths, principal, command=command)


def run_decision_as_agent(name: str, params: dict[str, Any], paths: BoxPaths,
                          agent: str) -> int:
    """run_decision as the agent *agent* (the MCP tools' route, which keeps
    mcp_tools out of boxmunge.api)."""
    from boxmunge.api.principal import Principal
    return run_decision(name, params, paths, Principal.agent(agent))


def run_verb(verb: str, args: list[str]) -> NoReturn:
    """`supply-chain <verb> <args>` from the CLI, as the operator."""
    from boxmunge.api.principal import Principal
    from boxmunge.paths import BoxPaths
    spec = DECISION_VERBS[verb]
    params = spec.params(verb, args)
    principal = Principal.operator("supervisor" if running_as_root() else "ssh")
    command = " ".join(shlex.quote(a) for a in [COMMAND, verb, *args])
    sys.exit(run_decision(spec.action, params, BoxPaths(), principal, command))
