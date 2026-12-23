# SPDX-License-Identifier: Apache-2.0
"""What a project key may do: the two presets, in one table.

A preset is a set of classes; a class names the shell command forms and the
actions that belong together. Anything not named here is the owner's: a new
command or action stays closed to project keys until it is added.

A command form is the command, with its verb where it has one ("secrets get").
A bare "security", "supply-chain" or "inbox" is its view. A preset says what a
key may do, never where: the caller also checks the project. It does not cover
the forms of a command that reach the whole box (`--host`), nor the refusals of
the release path (a host hook, a governed policy change, a git rollback).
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
class Preset:
    name: str
    classes: frozenset[str]

    def allows_command(self, form: str) -> bool:
        return any(form in CLASSES[name].commands for name in self.classes)

    def allows_action(self, action: str) -> bool:
        return any(action in CLASSES[name].actions for name in self.classes)


PRESETS: Mapping[str, Preset] = MappingProxyType({
    "observe": Preset("observe", frozenset({"session", "read"})),
    "maintain": Preset("maintain", frozenset(CLASSES)),
})
