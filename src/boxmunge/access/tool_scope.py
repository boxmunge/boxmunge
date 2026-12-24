# SPDX-License-Identifier: Apache-2.0
"""Each MCP tool as the deploy-shell command it stands for, so that one check
(command_scope.check) decides both.

A tool has the forms it may turn into, and a function from its arguments to the
form's command line. A tool that is not here is the owner's, as is one whose
forms are; guard tests keep the table complete and hold every argument of a
tool against the command line it gives.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from boxmunge.access.command_scope import FORMS, SESSION, Call, ScopeRefused, check
from boxmunge.access.presets import PRESETS

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity

Arguments = Mapping[str, Any]


@dataclass(frozen=True)
class ToolScope:
    forms: tuple[str, ...]
    arguments: Callable[[Arguments], list[str]]


def _line(*named: str, **options: str) -> Callable[[Arguments], list[str]]:
    """A command line of the arguments *named* in order, then an option per
    argument in *options*: with the argument's value, or alone for a true one."""
    def build(given: Arguments) -> list[str]:
        line = [str(given[name]) for name in named if given.get(name) is not None]
        for name, option in options.items():
            value = given.get(name)
            if value is True:
                line.append(option)
            elif value is not None and value is not False:
                line += [option, str(value)]
        return line
    return build


def _tool(form: str, *named: str, **options: str) -> ToolScope:
    return ToolScope((form,), _line(*named, **options))


_DEPLOY = {"ref": "--ref", "dry_run": "--dry-run", "no_pull": "--no-pull", "dns_pending": "--dns-pending"}
_VERSION = {"version": "--version", "as_json": "--json"}

TOOLS: Mapping[str, ToolScope] = MappingProxyType({
    # Any session
    "agent_help": _tool("agent-help", "topic"),
    "handshake": _tool("handshake"),
    "access_whoami": _tool("access whoami"),
    "access_requests": _tool("access requests"),
    "access_request": _tool("access request", "change", "name", label="--label", public_key="--public-key",
                            observe="--observe", expires="--expires", on_project="--project", level="--level"),
    # Reads
    "status": _tool("status"),
    "project_list": _tool("project-list"),
    "check": _tool("check", "project"),
    "log": _tool("log", project="--project", component="--component", level="--level", since="--since",
                 tail="--tail"),
    "domains": _tool("domains", "project"),
    "domain": _tool("domain", "name"),
    "tls_log": _tool("tls-log", "project", domain="--domain", since="--since"),
    "identity_status": _tool("identity status", "project"),
    "supply_chain": _tool("supply-chain", "project"),
    "inbox": _tool("inbox", "project"),
    # Releases and operation
    "prod_deploy": _tool("prod-deploy", "project", **_DEPLOY, redeploy="--redeploy"),
    "stage": _tool("stage", "project", **_DEPLOY),
    "promote": _tool("promote", "project", dry_run="--dry-run", no_pull="--no-pull", dns_pending="--dns-pending"),
    "unstage": _tool("unstage", "project", dry_run="--dry-run"),
    "rollback": _tool("rollback", "project", confirm="--yes"),
    "validate": _tool("validate", "project"),
    "backup": _tool("backup", "project"),
    "certs": _tool("certs retry", "project", dns_pending="--dns-pending"),
    # Supply chain
    "supply_chain_pin": _tool("supply-chain pin", "project", "service", reason="--reason"),
    "supply_chain_unpin": _tool("supply-chain unpin", "project", "service"),
    "supply_chain_approve": _tool("supply-chain approve", "project", "service"),
    "supply_chain_untrust": _tool("supply-chain untrust", "project", "id"),
    # Data
    "secrets": ToolScope(("secrets list", "secrets get", "secrets set", "secrets unset"),
                         lambda given: list(given["args"])),
    # The owner's
    "restore": _tool("restore", "project", snapshot="--snapshot", confirm="--yes"),
    "project_add": _tool("project-add", "name"),
    "project_delete": _tool("project-delete", "name", yes="--yes"),
    "upgrade": _tool("upgrade", version="--target"),
    "upgrade_howto": _tool("upgrade-howto", **_VERSION),
    "upgrade_check": _tool("upgrade-check", **_VERSION),
    "self_test": _tool("self-test", as_json="--json"),
    "health": _tool("health"),
    "identity_realms": _tool("identity realms"),
    "supply_chain_trust": _tool(
        "supply-chain trust", "project", "publisher", issuer="--issuer", subject_regexp="--subject-regexp",
        match_prefix="--match-prefix", reason="--reason", attestation="--attestation",
        source_repository="--source-repository"),
})


def command_line(tool: str, arguments: Arguments) -> tuple[str, list[str]]:
    """The deploy-shell command and arguments this tool call stands for."""
    if tool not in TOOLS:
        raise ScopeRefused(f"{tool} is the owner's; a project key may not call it.")
    scope = TOOLS[tool]
    line = scope.arguments(arguments)
    if len(scope.forms) > 1:        # the arguments name the verb themselves
        return scope.forms[0].partition(" ")[0], line
    command, _, verb = scope.forms[0].partition(" ")
    return command, [verb, *line] if verb else line


def check_tool(session: SessionIdentity, tool: str, arguments: Arguments) -> tuple[Call, list[str]]:
    """What a project key's tool call may touch and its argv, or ScopeRefused."""
    command, line = command_line(tool, arguments)
    call = check(session, command, line)
    if call.form not in TOOLS[tool].forms:
        raise ScopeRefused(f"{tool} does not run {call.form}.")
    return call, ["boxmunge-server", command, *line]


def callable_tools(session: SessionIdentity) -> frozenset[str]:
    """The tools some call of which this session may make."""
    if session.is_owner:
        raise ValueError("the owner's tools are not scoped")
    held = [PRESETS[grant.preset] for grant in session.grants]
    return frozenset(name for name, tool in TOOLS.items() if any(
        FORMS[form].kind == SESSION or any(preset.allows_command(form) for preset in held) for form in tool.forms))
