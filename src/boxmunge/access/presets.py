# SPDX-License-Identifier: Apache-2.0
"""What a project key may do: the two presets, in one table.

A preset is a set of classes; a class names the shell command forms and the
actions that belong together. Anything not named here is the owner's: a new
command or action stays closed to project keys until it is added.

A command form is the command, with its verb where it has one ("secrets get").
A bare "security", "supply-chain" or "inbox" is its view. A preset says what a
key may do, never where: the caller also checks the project. It does not cover
the refusals of the release path (a host hook, a governed policy change, a git
rollback).

FLAGS says which of a form's flags a project key may pass, and which are the
owner's: those that set a platform check aside or reach the whole box. A flag
named in neither is refused.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

# Action.scope: what an action touches. "project" takes a project the key must
# hold, "filtered" narrows its result to the key's projects, "box" is the owner's.
SCOPE_PROJECT = "project"
SCOPE_FILTERED = "filtered"
SCOPE_BOX = "box"
ACTION_SCOPES = frozenset({SCOPE_PROJECT, SCOPE_FILTERED, SCOPE_BOX})

# The form of an scp upload, which has no command name.
UPLOAD = "scp upload"


@dataclass(frozen=True)
class AccessClass:
    commands: frozenset[str]
    actions: frozenset[str]


def _of(commands: tuple[str, ...], actions: tuple[str, ...]) -> AccessClass:
    return AccessClass(frozenset(commands), frozenset(actions))


CLASSES: Mapping[str, AccessClass] = MappingProxyType({
    "session": _of(
        ("help", "agent-help", "version", "handshake", "mcp-serve",
         "access whoami", "access request", "access requests"),
        ("platform.info", "access.whoami", "access.request", "access.requests")),
    "read": _of(
        ("status", "project-list", "check", "log", "logs", "tls-log", "domains", "domain",
         "jobs", "job show", "security", "supply-chain", "inbox", "identity status"),
        ("status.get", "projects.list", "project.get", "project.health", "project.logs",
         "oplog.query", "project.tls_log", "domains.list", "domain.lookup", "jobs.list",
         "job.get", "job.events", "security.summary", "security.project",
         "supply_chain.summary", "supply_chain.project", "inbox.list", "backups.list",
         "identity.status")),
    "release": _of(
        ("stage", "unstage", "promote", "prod-deploy", "rollback", "validate", "inbox clean",
         "job run", UPLOAD),
        ("project.stage", "project.unstage", "project.promote", "project.deploy",
         "project.rollback")),
    "operate": _of(
        ("pause", "resume", "backup", "certs retry"),
        ("project.pause", "project.resume", "project.backup", "project.certs_retry")),
    "supply-chain": _of(
        ("security scan", "supply-chain approve", "supply-chain pin", "supply-chain unpin",
         "supply-chain untrust"),
        ("project.rescan", "supply_chain.approve", "supply_chain.pin", "supply_chain.unpin",
         "supply_chain.untrust")),
    "data": _of(
        ("secrets list", "secrets get", "secrets set", "secrets unset", "data adopt",
         "data chown", "identity rotate-secret"),
        ("identity.rotate_secret",)),
    "recovery": _of(("test-restore", "rehearse"), ("project.rehearse",)),
})


@dataclass(frozen=True)
class FormFlags:
    allowed: frozenset[str] = frozenset()
    owner_only: frozenset[str] = frozenset()


def _flags(allowed: str = "", owner_only: str = "") -> FormFlags:
    return FormFlags(frozenset(allowed.split()), frozenset(owner_only.split()))


# Printing a command's usage runs nothing, so every form takes these.
HELP_FLAGS = frozenset({"-h", "--help"})

# By command form; a form that takes no flags is not listed. Where a flag has an
# action parameter, the parameter's x-tier says the same thing.
FLAGS: Mapping[str, FormFlags] = MappingProxyType({
    "access whoami": _flags("--json"),
    "access request": _flags("--label --public-key --observe --expires --project --level"),
    "access requests": _flags("--json"),
    "status": _flags("--json"),
    "project-list": _flags("--json"),
    "check": _flags("--json"),
    "log": _flags("--json --all --containers --project --component --level --since --tail"),
    "logs": _flags("--follow --staging --tail", "--host --boxmunge"),
    "tls-log": _flags("--json --domain --since"),
    "domains": _flags("--json"),
    "domain": _flags("--json"),
    "jobs": _flags("--json --running --project"),
    "job show": _flags("--json --events"),
    "job run": _flags("--detach"),
    "security": _flags("--json"),
    "security scan": _flags("", "--apply-held"),
    "supply-chain": _flags("--json"),
    "supply-chain pin": _flags("--reason"),
    "supply-chain untrust": _flags("", "--host"),
    "inbox": _flags("--json"),
    "inbox clean": _flags("--yes"),
    "identity status": _flags("--json"),
    "identity rotate-secret": _flags("--staging --revoke-previous --revoke-sessions"),
    "validate": _flags("--json"),
    "stage": _flags("--ref --no-pull --dry-run --dns-pending --reason",
                    "--public-staging --allow-security-regression"),
    "unstage": _flags("--dry-run"),
    "promote": _flags("--no-pull --dry-run --dns-pending --reason", "--allow-security-regression"),
    "prod-deploy": _flags("--ref --no-pull --dry-run --redeploy --dns-pending --reason",
                          "--no-snapshot --accept-stale-kev --allow-security-regression --abandon"),
    "rollback": _flags("--yes --reason", "--leave-realm --allow-security-regression"),
    "pause": _flags("--yes --reason", "--no-snapshot"),
    "resume": _flags("--yes --no-start", "--skip-security-checks"),
    "certs retry": _flags("--dns-pending"),
    "secrets list": _flags("", "--host"),
    "secrets get": _flags("", "--host"),
    "secrets set": _flags("", "--host"),
    "secrets unset": _flags("", "--host"),
    "data chown": _flags("--staging", "--no-snapshot"),
    "test-restore": _flags("", "--allow-unsigned --trust-key"),
    "rehearse": _flags("--snapshot", "--scheduled"),
})


@dataclass(frozen=True)
class Preset:
    name: str
    classes: frozenset[str]

    def allows_command(self, form: str, flags: frozenset[str] = frozenset()) -> bool:
        """Whether a key may run *form* with *flags*, every argument that starts with a dash."""
        return (any(form in CLASSES[name].commands for name in self.classes)
                and flags <= HELP_FLAGS | FLAGS.get(form, FormFlags()).allowed)

    def allows_action(self, action: str) -> bool:
        return any(action in CLASSES[name].actions for name in self.classes)


PRESETS: Mapping[str, Preset] = MappingProxyType({
    "observe": Preset("observe", frozenset({"session", "read"})),
    "maintain": Preset("maintain", frozenset(CLASSES)),
})
