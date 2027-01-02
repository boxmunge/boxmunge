# SPDX-License-Identifier: Apache-2.0
"""Whose each deploy-shell command is, and which project a command line names.

FORMS classifies every form of every command the deploy shell allows. The
owner's sessions never reach this table. For a project key, check() reads a
command line into its form, flags and project, and refuses it unless one of the
key's presets allows the form and the flags on that project. A command, verb or
flag that no table names is refused; guard tests keep FORMS complete, and hold
each project position against the command's own parser. An MCP tool is checked
here too, as the command line it stands for (access/tool_scope.py).

What the check decides and what the command then acts on can differ when
something changes in between. Each such pair, and what closes it:

  the key's grants         the session is resolved again for the next request;
                           an action checks them again when it is invoked, and
                           a queued job when its worker starts
  a project name           a name is not used again while a grant or a job
                           names the project's id; the core opens the project by
                           the name that was checked, and never resolves it anew
  a release's git commit,  release_check.prepare names the exact release it
  bundle, staged release   read, and the core refuses any other
  or rollback target
  an uploaded bundle       the manifest is read from the file in the session's
                           own directory, and that same file is moved
  an inbox bundle's owner  the listing and `inbox clean` each read the
                           project's own prefix; nothing is carried over
  a job's id               the record is read once per answer, and a job never
                           changes its project
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Mapping

from boxmunge.access.presets import FLAGS, HELP_FLAGS, PRESETS, FormFlags

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity

# Whose a form is.
OWNER = "owner"            # no project key runs it
SESSION = "session"        # names no project; any key
PROJECT = "project"        # needs a project the key holds
FILTERED = "filtered"      # the key's projects, or the one it names
ACTION = "action"          # the action API checks the project in its params

WHOAMI = "boxmunge access whoami"


@dataclass(frozen=True)
class FormScope:
    kind: str
    # The options that take the next argument as their value.
    options: frozenset[str] = frozenset()
    # Where the project is: the position among the form's own arguments, or
    # the option that names it. None: the form names no project.
    position: int | None = None
    option: str | None = None


def _project(options: str = "") -> FormScope:
    return FormScope(PROJECT, frozenset(options.split()), position=0)


def _filtered(position: int | None = None, options: str = "", option: str | None = None) -> FormScope:
    return FormScope(FILTERED, frozenset(options.split()), position, option)


_OWNER, _SESSION = FormScope(OWNER), FormScope(SESSION)

# A command with verbs has one row per verb. Its bare name is a row only when
# the command also runs without a verb.
FORMS: Mapping[str, FormScope] = MappingProxyType({
    # Any session
    "help": _SESSION, "agent-help": _SESSION, "version": _SESSION, "handshake": _SESSION,
    "mcp-serve": _SESSION,
    "access whoami": _SESSION, "access requests": _SESSION,
    "access request": FormScope(SESSION, frozenset("--label --public-key --expires --project --level".split())),
    # Reads
    "status": _filtered(), "project-list": _filtered(),
    "check": _project(), "logs": _project("--tail"), "tls-log": _project("--domain --since"),
    "log": _filtered(options="--project --component --level --since --tail", option="--project"),
    "domains": _filtered(0), "domain": _filtered(),
    "jobs": _filtered(options="--project", option="--project"), "job show": _filtered(),
    "security": _filtered(0), "supply-chain": _filtered(0), "inbox": _filtered(0),
    "identity status": _project(),
    # Releases
    "stage": _project("--ref --reason"), "unstage": _project(), "promote": _project("--reason"),
    "prod-deploy": _project("--ref --reason"), "rollback": _project("--reason"),
    "validate": _project(), "inbox clean": _filtered(0), "job run": FormScope(ACTION),
    # Operation
    "pause": _project("--reason"), "resume": _project(), "backup": _project(), "certs retry": _project(),
    # Supply chain
    "security scan": _project(), "supply-chain approve": _project(), "supply-chain pin": _project("--reason"),
    "supply-chain unpin": _project(), "supply-chain untrust": _project(),
    # Data
    "secrets list": _project(), "secrets get": _project(), "secrets set": _project(), "secrets unset": _project(),
    "data adopt": _project(), "data chown": _project(), "identity rotate-secret": _project(),
    # Recovery
    "test-restore": _project("--trust-key"), "rehearse": _project("--snapshot"),
    # The owner's
    **dict.fromkeys((
        "doctor", "test-alert", "add-git-project", "project-delete", "project-add", "diff", "recover",
        "plugin-deploy", "plugin-rollback", "plugin-status", "plugin-layouts", "plugin-update", "plugin",
        "check-all", "backup-all", "backup-sync", "backup-key", "backup-remote", "restore", "caddy-status",
        "console", "health", "ui", "self-test", "upgrade", "upgrade-howto", "upgrade-check", "docker-patch",
        "security suppress", "security unsuppress", "security resume", "security kev-watch",
        "security autofix-queue", "rehearse schedule",
        "supply-chain skip-cooldown", "supply-chain accept-drift", "supply-chain trust",
        "identity realms", "identity invite", "identity members", "identity disable", "identity enable",
        "identity reinvite", "identity reconcile", "identity retire", "identity prune", "identity restore",
        "identity offbox-adopt", "identity keys-rotate", "identity brand", "identity journal-quota",
        "access add", "access revoke", "access approve", "access verify", "access import-keys", "access render",
    ), _OWNER),
})


def _verbs() -> dict[str, frozenset[str]]:
    verbs: dict[str, set[str]] = {}
    for form in FORMS:
        command, _, verb = form.partition(" ")
        if verb:
            verbs.setdefault(command, set()).add(verb)
    return {command: frozenset(found) for command, found in verbs.items()}


VERBS: Mapping[str, frozenset[str]] = MappingProxyType(_verbs())


class ScopeRefused(Exception):
    """Why a project key may not run this. The text is for the terminal; it
    never quotes an argument other than a project name or a flag."""


@dataclass(frozen=True)
class Call:
    """A command line as the check reads it."""

    form: str
    kind: str
    flags: frozenset[str] = frozenset()
    project: str | None = None
    # The projects the key may use this form on, when it names none.
    projects: frozenset[str] = field(default_factory=frozenset)

    @property
    def wants_help(self) -> bool:
        return bool(self.flags & HELP_FLAGS)


def _form(command: str, args: list[str]) -> tuple[str, list[str]]:
    """The form a command line names, and the form's own arguments."""
    verbs = VERBS.get(command, frozenset())
    at = 0
    if command == "supply-chain":       # its verb may follow its options
        from boxmunge.commands.supply_chain_decide import positionals
        at = next(iter(positionals(args)), 0)
    if args[at:at + 1] and args[at] in verbs:
        return f"{command} {args[at]}", args[:at] + args[at + 1:]
    if command not in FORMS:
        if verbs:
            raise ScopeRefused(f"{command} needs one of its verbs. See: boxmunge {command} --help")
        raise ScopeRefused(f"{command} is the owner's; a project key may not run it.")
    return command, args


def classify(command: str, args: list[str]) -> Call:
    """*command* with *args* as a form, its flags and the project it names.

    Every argument that starts with a dash counts as a flag, one in the place
    of an option's value included, so a doubtful command line is refused."""
    form, rest = _form(command, args)
    scope = FORMS[form]
    flags, named, values = set(), [], {}
    option = None
    for token in rest:
        if token.startswith("-") and token != "-":
            option = token.split("=", 1)[0]
            # --help=x asks for no help: the command would run.
            flags.add(token if option in HELP_FLAGS else option)
            option = option if "=" not in token and option in scope.options else None
        elif option is not None:
            if option in values:
                raise ScopeRefused(f"{form}: {option} is given more than once.")
            values[option], option = token, None
        else:
            named.append(token)
    project = values.get(scope.option) if scope.option else None
    if scope.position is not None and len(named) > scope.position:
        project = named[scope.position]
    if form == command and project in VERBS.get(command, ()):
        # The command's own parser may read the word as its verb.
        raise ScopeRefused(f"Put {project!r} directly after {command}.")
    return Call(form, scope.kind, frozenset(flags), project)


def _not_covered(session: SessionIdentity, call: Call) -> str:
    """Why no preset of the key allows this form with these flags."""
    if call.kind == OWNER:
        return f"{call.form} is the owner's; a project key may not run it."
    if any(PRESETS[grant.preset].allows_command(call.form) for grant in session.grants):
        known = FLAGS.get(call.form, FormFlags())
        barred = sorted(call.flags - known.allowed - HELP_FLAGS)
        if owners := [flag for flag in barred if flag in known.owner_only]:
            return f"{call.form} {owners[0]} is the owner's; a project key may not use it."
        return f"{call.form} takes no option {barred[0]}. See: boxmunge {call.form.split()[0]} --help"
    return f"Your key's access does not cover {call.form}. See it with: {WHOAMI}"


def check(session: SessionIdentity, command: str, args: list[str]) -> Call:
    """The call a project key makes with this command line, or ScopeRefused."""
    if session.is_owner:
        raise ValueError("the owner's commands are not scoped")
    call = classify(command, args)
    held = {name: PRESETS[grant.preset] for name in session.projects
            if (grant := session.grant_for(name)) is not None}
    allowed = frozenset(name for name, preset in held.items() if preset.allows_command(call.form, call.flags))
    if call.kind == SESSION and PRESETS["observe"].allows_command(call.form, call.flags):
        return call
    if call.kind == OWNER or not allowed:
        raise ScopeRefused(_not_covered(session, call))
    if call.project is not None and call.project not in allowed:
        raise ScopeRefused(f"Your key may not run {call.form} on {call.project!r}. "
                           f"See its projects with: {WHOAMI}")
    if call.kind == PROJECT and call.project is None and not call.wants_help:
        raise ScopeRefused(f"{call.form} needs a project. See: boxmunge {call.form.split()[0]} --help")
    return Call(call.form, call.kind, call.flags, call.project, allowed)
