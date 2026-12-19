# SPDX-License-Identifier: Apache-2.0
"""Root-held box consent and pure project/plugin access resolution.

AccessUnavailable means access must be denied. A3 must surface the error in
health, including missing consent; it must not replace it with empty consent
or defaults. Box-wide actions need separate root-held per-plugin enablement
and are always refused here, regardless of project or wildcard consent.
Named security operations use separate root-held per-plugin flags.
"""
from __future__ import annotations

import fcntl
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar, Mapping

import yaml

from boxmunge import plugin_policy
from boxmunge.closed_manifest import check_fields
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_walk import descend
from boxmunge.lock_file import LockFile
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.plugin_consent_schema import ConsentTier, ProjectConsent
from boxmunge.redeploy_hint import redeploy_either
from boxmunge.plugin_policy import BOX_WIDE_ACTIONS, AccessUnavailable, BoxPolicy

if TYPE_CHECKING:
    from boxmunge.plugin_root_flags import RootFlags

SECURITY_COMMAND = "sudo boxmunge-server plugin access security {plugin} on"
SENSITIVE_ADD_COMMAND = "sudo boxmunge-server plugin access sensitive add {plugin} --read {read} --project {project}"

ACCESS_ADD_COMMAND = "sudo boxmunge-server plugin access add {plugin} --project {project} --level {tier}"
# The origin of root's "*" observe entry that `ui enable` writes for the
# platform dashboard: it views every project, including ones added later.
AUTO_JOIN_ORIGIN = "ui enable"


def check_project(name):
    if name != "*":
        validate_storage_project_name(name)


@dataclass(frozen=True)
class ConsentEntry:
    tier: ConsentTier
    origin: str

    def __post_init__(self):
        if not isinstance(self.tier, str) or self.tier not in ("observe", "operate", "manage"):
            raise ValueError("Plugin consent tier must be observe, operate or manage.")
        if not isinstance(self.origin, str) or not self.origin.strip():
            raise ValueError("Plugin consent origin must be a nonempty string.")


@contextmanager
def consent_lock(paths, name="plugin-access.lock"):
    """Use the same private directory and flock pattern as box appearance."""
    if os.geteuid() != plugin_policy.OWNER:
        raise PermissionError("Plugin access changes need root. Run sudo boxmunge-server plugin access.")
    parent = plugin_policy._open_config(paths)
    try:
        try:
            os.mkdir("ui-state", mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        private = descend(parent, ["ui-state"], paths.config)
        try:
            st = os.fstat(private)
            if st.st_uid != plugin_policy.OWNER or stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError("Plugin access locks need a root-owned config/ui-state directory with mode 0700.")
        finally:
            os.close(private)
    finally:
        os.close(parent)

    def setup(fd, _):
        if os.fstat(fd).st_uid != plugin_policy.OWNER:
            raise ValueError("Plugin access lock must be root-owned.")
        os.fchmod(fd, 0o600)

    file = paths.config / "ui-state" / name
    with LockFile(file, create_dir=False, setup=setup) as held:
        held.acquire(fcntl.LOCK_EX)
        yield


@dataclass(frozen=True)
class BoxConsent:
    entries: Mapping[str, Mapping[str, ConsentEntry]] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self):
        if type(self.entries) is not MappingProxyType:
            raise ValueError("Box consent entries must come from BoxConsent.of.")
        for project, plugins in self.entries.items():
            check_project(project)
            if type(plugins) is not MappingProxyType:
                raise ValueError("Box consent entries must come from BoxConsent.of.")
            for plugin, entry in plugins.items():
                validate_project_name(plugin)
                if not isinstance(entry, ConsentEntry):
                    raise ValueError("Box consent entries must contain a tier and an origin.")

    @classmethod
    def of(cls, entries=None):
        """Read-only consent built from {project: {plugin: ConsentEntry}}."""
        return cls(MappingProxyType({project: MappingProxyType(dict(plugins))
                                     for project, plugins in (entries or {}).items()}))

    @classmethod
    def load(cls, paths, *, owner=None):
        return cls._load(paths, owner=owner)

    @classmethod
    def _load(cls, paths, *, initialize_missing=False, owner=None):
        """Only a locked root mutation may initialize an absent consent file."""
        try:
            doc = plugin_policy._read_document(paths, "plugin-access.yml", owner=owner)
            if doc is None:
                if initialize_missing:
                    return cls()
                raise FileNotFoundError("No box consent file exists.")
            return cls._from_document(doc)
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(f"plugin-access.yml is unavailable: {exc}") from exc

    @classmethod
    def create_empty(cls, paths):
        """Create first-install consent under the mutation lock; retain existing bytes."""
        with consent_lock(paths):
            doc = plugin_policy._read_document(paths, "plugin-access.yml")
            if doc is not None:
                return cls.load(paths)
            atomic_write_bytes(paths.config / "plugin-access.yml",
                               b"version: 1\nentries: {}\n", mode=0o644,
                               owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
            return cls()

    @classmethod
    def _from_document(cls, doc):
        check_fields(doc, "plugin-access", {"version", "entries"})
        if type(doc["version"]) is not int or doc["version"] != 1:
            raise ValueError("plugin-access.version must be 1.")
        if not isinstance(doc["entries"], dict):
            raise ValueError("plugin-access.entries must be a mapping.")
        entries = {}
        for project, plugins in doc["entries"].items():
            check_project(project)
            if not isinstance(plugins, dict):
                raise ValueError("Each box consent project must map named plugins to entries.")
            entries[project] = {}
            for plugin, entry in plugins.items():
                validate_project_name(plugin)
                check_fields(entry, "plugin-access entry", {"tier", "origin"})
                entries[project][plugin] = ConsentEntry(**entry)
        return cls.of(entries)

    @classmethod
    def _change(cls, paths, mutate):
        with consent_lock(paths):
            entries = {project: dict(plugins) for project, plugins in cls._load(paths, initialize_missing=True).entries.items()}
            mutate(entries)
            result = cls.of(entries)
            doc = {"version": 1, "entries": {
                project: {plugin: {"tier": entry.tier, "origin": entry.origin}
                          for plugin, entry in plugins.items()}
                for project, plugins in result.entries.items()}}
            body = yaml.safe_dump(doc, sort_keys=True).encode("utf-8")
            if len(body) > plugin_policy.MAX_BYTES:
                raise ValueError("Box consent exceeds 64 KiB. Remove unused entries before adding more.")
            atomic_write_bytes(paths.config / "plugin-access.yml", body, mode=0o644,
                               owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
            return result

    @classmethod
    def add(cls, paths, project, plugin, tier, origin):
        check_project(project)
        validate_project_name(plugin)
        entry = ConsentEntry(tier, origin)
        def mutate(entries):
            entries.setdefault(project, {})[plugin] = entry
        return cls._change(paths, mutate)

    @classmethod
    def add_if_absent(cls, paths, project, plugin, tier, origin):
        """Add the entry only if `plugin` has none for `project`, decided under
        the consent lock so a concurrent grant is never replaced. Whether it was added."""
        check_project(project)
        validate_project_name(plugin)
        entry, added = ConsentEntry(tier, origin), []
        def mutate(entries):
            if plugin not in entries.get(project, {}):
                entries.setdefault(project, {})[plugin] = entry
                added.append(True)
        cls._change(paths, mutate)
        return bool(added)

    @classmethod
    def remove(cls, paths, project, plugin):
        check_project(project)
        validate_project_name(plugin)
        def mutate(entries):
            if project in entries:
                entries[project].pop(plugin, None)
                if not entries[project]:
                    del entries[project]
        return cls._change(paths, mutate)

    @classmethod
    def clear_project(cls, paths, project):
        check_project(project)
        return cls._change(paths, lambda entries: entries.pop(project, None))

    @classmethod
    def entries_naming_plugin(cls, paths, plugin) -> list[str]:
        validate_project_name(plugin)
        return sorted(project for project, plugins in cls.load(paths).entries.items() if plugin in plugins)


@dataclass(frozen=True)
class Need:
    kind: str
    op: str | None = None
    APP_DATA: ClassVar["Need"]
    APP_ACTION: ClassVar["Need"]

    def __post_init__(self):
        if self.kind in ("platform_read", "platform_action", "sensitive_read", "security_view"):
            if not isinstance(self.op, str) or not self.op:
                raise ValueError("This access need must name an operation.")
        elif self.kind in ("app_data", "app_action"):
            if self.op is not None:
                raise ValueError("An app need takes no platform operation.")
        else:
            raise ValueError("Unknown plugin access need.")

    @classmethod
    def PLATFORM_READ(cls, op):
        return cls("platform_read", op)

    @classmethod
    def PLATFORM_ACTION(cls, op):
        return cls("platform_action", op)

    @classmethod
    def SENSITIVE_READ(cls, op):
        return cls("sensitive_read", op)

    @classmethod
    def SECURITY_VIEW(cls, op):
        return cls("security_view", op)


Need.APP_DATA = Need("app_data")
Need.APP_ACTION = Need("app_action")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    remedy: str


def resolve(policy: BoxPolicy, box: BoxConsent, project_consent: ProjectConsent,
            plugin: str, project: str | None, need: Need, *, flags: RootFlags) -> Decision:
    """Combine supplied consent values under policy; ceremony is checked by apid."""
    validate_project_name(plugin)
    if project is not None:
        validate_storage_project_name(project)
    if not isinstance(need, Need):
        raise ValueError("Plugin access requires a Need.")
    if need.kind == "platform_action" and need.op in BOX_WIDE_ACTIONS:
        return Decision(False, f"{need.op} is box-wide and needs separate root enablement for this plugin.",
                        "Ask root about separate per-plugin enablement; project and wildcard consent cannot grant it.")
    if need.kind == "sensitive_read":
        if policy.sensitive_read(need.op) is None:
            return _policy_refusal(need)
        if flags.permits_sensitive(project, plugin, need.op):
            return Decision(True, "Root permits this sensitive read within box policy.", "")
        command = SENSITIVE_ADD_COMMAND.format(plugin=plugin, project=project,
                                               read={"project.logs": "logs", "security.project": "security"}[need.op])
        return Decision(False, f"{need.op} needs root's sensitive-read entry for plugin {plugin} and project {project}.",
                        f"Ask root: `{command}`.")
    if need.kind == "security_view":
        if policy.security_view(need.op) is None:
            return _policy_refusal(need)
        if plugin in flags.security:
            return Decision(True, "Root's security flag permits this operation; reads run on the passkey sign-in session, ending a session needs a fresh passkey.", "")
        return Decision(False, f"{need.op} needs root's security flag for plugin {plugin}.",
                        f"Ask root: `{SECURITY_COMMAND.format(plugin=plugin)}`. Reads then run on the passkey sign-in session.")
    if need.kind == "platform_read":
        permitted = policy.platform_read(need.op)
    elif need.kind == "platform_action":
        permitted = policy.platform_action(need.op) is not None
    else:
        permitted = policy.app_data if need == Need.APP_DATA else policy.app_action
    if not permitted:
        return _policy_refusal(need)
    if need.kind == "platform_read":
        return Decision(True, "Box policy permits this platform read without project consent.", "")

    if project is None:
        return Decision(False, "This operation requires an explicit project.",
                        "Choose the project whose consent covers this operation.")
    tiers = [project_consent.allow.get(plugin), project_consent.wildcard]
    for scope in (project, "*"):
        entry = box.entries.get(scope, {}).get(plugin)
        if entry is not None:
            tiers.append(entry.tier)
    required = "observe" if need == Need.APP_DATA else "operate" if need == Need.APP_ACTION else "manage"
    levels = ("observe", "operate", "manage")
    if any(tier is not None and levels.index(tier) >= levels.index(required) for tier in tiers):
        return Decision(True, f"Project consent permits {required} access within box policy.", "")
    command = ACCESS_ADD_COMMAND.format(project=project, plugin=plugin, tier=required)
    return Decision(False, f"Project {project} does not allow plugin {plugin} to {required}.",
                    f"Add `plugins: allow: {{{plugin}: {required}}}` to {project}'s manifest.yml and redeploy it with {redeploy_either(project)}, "
                    f"or ask root: `{command}`.")


def _policy_refusal(need: Need) -> Decision:
    return Decision(False, f"Box policy does not permit {need.op or need.kind} for plugins through {need.kind}.",
                    "Ask root to check config/plugin-policy.yml. Only built-in operations can be enabled.")
