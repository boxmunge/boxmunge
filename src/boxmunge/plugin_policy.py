# SPDX-License-Identifier: Apache-2.0
"""A root-held ceiling over named platform operations and app access.

plugin-policy.yml has version: 1 and optional platform_reads, platform_actions,
sensitive_reads and security_views lists (subsets of the built-ins), plus
app_data and app_action booleans. Omitted fields retain the built-in ceiling. Action
ceremony tiers are fixed here; the file can remove actions, never retier them.

Loading unavailable policy or consent raises AccessUnavailable. A3 must deny
access and surface this error in health; it must never substitute defaults.
Only an absent policy file uses the built-in ceiling.
"""
import os
import stat
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from types import MappingProxyType

import yaml

from boxmunge.closed_manifest import check_fields
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import open_dir_beneath

OWNER = 0
GROUP = 0
MAX_BYTES = 64 * 1024


class AccessUnavailable(ValueError):
    """Root-held access configuration cannot be loaded; callers must deny."""


class Tier(str, Enum):
    """The ceremony required after policy and consent permit an action."""

    SESSION = "session"
    PASSKEY = "passkey"


# Default reads need no project consent. Logs and all security views are
# excluded: root flags grant them separately, still capped by policy.
DEFAULT_READS = frozenset({
    "status.get", "health.get", "jobs.list", "job.get", "project.get",
    "backups.list", "appearance.get", "themes.list", "themes.asset", "metrics.get",
    "traffic.get", "shield.get", "usage.get", "schedule.get",
})
# These reads need a separate root-held per-plugin/project flag, never consent.
SENSITIVE_READS = frozenset({"project.logs", "security.project"})
# Security flag operations always need a passkey, including their views.
# Box-wide security views and ending other sessions: they sit behind the root-held
# per-plugin security flag. supply_chain.project is among them (it is a supply-chain
# view, not the per-project sensitive read security.project).
SECURITY_OPERATIONS = frozenset({
    "sessions.end", "security.summary", "supply_chain.summary", "supply_chain.project",
})

# app.catalog lists a project's own declared data and actions, which the project
# chooses to expose: it is custom app data (needs observe consent), not a default read.
APP_DATA_OPERATIONS = frozenset({"app.catalog", "app.data"})

# UI-role operations. Screen changes need a passkey each time; appearance and
# the dashboard's own screen listing use a live login session.
# Box settings: reads and test alerts use the session; writes a passkey each time.
UI_ROLE_OPERATIONS = MappingProxyType({
    "appearance.set": "ui", "walls.create": "ui", "walls.extend": "ui", "walls.end": "ui",
    "walls.allow": "ui", "walls.link": "ui",
    "walls.list": "ui", "settings.get": "ui", "settings.set_offsite": "ui",
    "settings.clear_offsite": "ui", "settings.set_alerts": "ui", "settings.clear_alerts": "ui",
    "settings.test_alerts": "ui", "settings.set_alert_channel": "ui",
    "settings.clear_alert_channel": "ui", "settings.test_alert_channel": "ui"})

# Catalogue operations with supervisor_only or without a required project.
# This set only refuses platform ACTION Needs; reads use DEFAULT_READS.
# Kept explicit so this module does not import the API package. New catalogue
# operations remain unavailable until deliberately classified here.
BOX_WIDE_ACTIONS = frozenset({
    "access.approve", "access.request", "access.requests", "access.whoami",
    "appearance.get", "appearance.set", "domain.lookup", "domains.list",
    "health.get", "identity.disable", "identity.enable", "identity.invite", "identity.members",
    "identity.realms", "identity.reinvite", "inbox.list", "job.events", "job.get", "jobs.list",
    "metrics.get", "oplog.query", "platform.info", "projects.list", "security.summary",
    "sessions.end", "settings.clear_alert_channel", "settings.clear_alerts",
    "settings.clear_offsite", "settings.get", "settings.set_alert_channel",
    "settings.set_alerts", "settings.set_offsite", "settings.test_alert_channel",
    "settings.test_alerts", "schedule.get", "shield.get",
    "status.get", "supply_chain.accept_drift",
    "supply_chain.skip_cooldown", "supply_chain.summary",
    "supply_chain.trust_host", "supply_chain.untrust_host",
    "themes.asset", "themes.list", "traffic.get", "usage.get", "walls.allow", "walls.create", "walls.extend",
    "walls.end", "walls.link", "walls.list",
})

# All listed platform actions need manage consent and the named ceremony.
# project.deploy requires the later admission layer to pin its release.
ACTION_TIERS = MappingProxyType({
    "project.backup": Tier.SESSION,
    "project.health": Tier.SESSION,
    "project.pause": Tier.PASSKEY,
    "project.resume": Tier.SESSION,
    "project.rollback": Tier.PASSKEY,
    "project.restore": Tier.PASSKEY,
    "project.deploy": Tier.PASSKEY,
    "supply_chain.pin": Tier.PASSKEY,
    "supply_chain.unpin": Tier.PASSKEY,
    "supply_chain.approve": Tier.PASSKEY,
})


def _open_config(paths, *, owner=None):
    """Open config beneath the box root, refusing links within it."""
    owner = OWNER if owner is None else owner
    fd = open_dir_beneath(paths.root, ["config"])
    try:
        st = os.fstat(fd)
        if st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError("Plugin access needs a root-owned config directory without group or other write permission.")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_document(paths, name, *, owner=None):
    """Read a bounded root-owned 0644 file; only absence means no document."""
    try:
        parent = _open_config(paths, owner=owner)
    except FileNotFoundError:
        return None
    try:
        try:
            fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=parent)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if st.st_uid != (OWNER if owner is None else owner) or stat.S_IMODE(st.st_mode) != 0o644:
                raise ValueError(f"{name} must be root-owned with mode 0644. Correct it as root before using plugin access.")
            if st.st_size > MAX_BYTES:
                raise ValueError(f"{name} exceeds 64 KiB.")
            body = stream.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError(f"{name} exceeds 64 KiB.")
    finally:
        os.close(parent)
    try:
        doc = yaml.safe_load(body.decode("utf-8"))
    except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
        raise ValueError(f"{name} could not be parsed as UTF-8 YAML.") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{name} must contain a mapping.")
    return doc


def _subset(value, permitted, field):
    if not isinstance(value, (list, tuple, set, frozenset)) or any(not isinstance(op, str) for op in value):
        raise ValueError(f"{field} must be a list of operation names.")
    selected = frozenset(value)
    if len(selected) != len(value):
        raise ValueError(f"{field} must not repeat operation names.")
    if not selected <= permitted:
        raise ValueError(f"{field} can only remove built-in operations; it cannot add reads or actions.")
    return selected


@dataclass(frozen=True)
class BoxPolicy:
    platform_reads: frozenset[str] = DEFAULT_READS
    platform_actions: frozenset[str] = frozenset(ACTION_TIERS)
    app_data: bool = True
    app_action: bool = True
    sensitive_reads: frozenset[str] = SENSITIVE_READS
    security_views: frozenset[str] = SECURITY_OPERATIONS

    def __post_init__(self):
        if type(self.platform_reads) is not frozenset or type(self.platform_actions) is not frozenset:
            raise ValueError("platform_reads and platform_actions must be frozensets.")
        _subset(self.platform_reads, DEFAULT_READS, "platform_reads")
        _subset(self.platform_actions, ACTION_TIERS.keys(), "platform_actions")
        for name, ceiling in (("sensitive_reads", SENSITIVE_READS), ("security_views", SECURITY_OPERATIONS)):
            selected = getattr(self, name)
            if type(selected) is not frozenset:
                raise ValueError(f"{name} must be a frozenset.")
            _subset(selected, ceiling, name)
        if type(self.app_data) is not bool or type(self.app_action) is not bool:
            raise ValueError("app_data and app_action must be booleans.")

    @classmethod
    def load(cls, paths, *, owner=None):
        """Installed readers use root; explicit dev fixtures use their fixed owner."""
        try:
            doc = _read_document(paths, "plugin-policy.yml", owner=owner)
            if doc is None:
                return cls()
            check_fields(doc, "plugin-policy", {"version"}, {"platform_reads", "platform_actions", "app_data", "app_action", "sensitive_reads", "security_views"})
            if type(doc["version"]) is not int or doc["version"] != 1:
                raise ValueError("plugin-policy.version must be 1.")
            for field in ("platform_reads", "platform_actions", "sensitive_reads", "security_views"):
                if field in doc and not isinstance(doc[field], list):
                    raise ValueError(f"plugin-policy.{field} must be a list of operation names.")
            fields = {key: value for key, value in doc.items() if key != "version"}
            if "platform_reads" in fields:
                fields["platform_reads"] = _subset(fields["platform_reads"], DEFAULT_READS, "platform_reads")
            if "platform_actions" in fields:
                fields["platform_actions"] = _subset(fields["platform_actions"], ACTION_TIERS.keys(), "platform_actions")
            for field, ceiling in (("sensitive_reads", SENSITIVE_READS), ("security_views", SECURITY_OPERATIONS)):
                if field in fields:
                    fields[field] = _subset(fields[field], ceiling, field)
            return cls(**fields)
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(f"plugin-policy.yml is unavailable: {exc}") from exc

    def platform_read(self, op: str) -> bool:
        return op in self.platform_reads

    def platform_action(self, op: str) -> Tier | None:
        return ACTION_TIERS[op] if op in self.platform_actions else None

    def sensitive_read(self, op: str) -> Tier | None:
        """Sensitive reads always need a passkey, like security views."""
        return Tier.PASSKEY if op in self.sensitive_reads else None

    def security_view(self, op: str) -> Tier | None:
        return Tier.PASSKEY if op in self.security_views else None
