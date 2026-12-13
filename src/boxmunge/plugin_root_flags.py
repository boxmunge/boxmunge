# SPDX-License-Identifier: Apache-2.0
"""Root-held sensitive reads and security flags, separate from project consent.

An absent plugin-root-flags.yml grants nothing. Unsafe or corrupt state raises
AccessUnavailable; callers must deny access and surface the error in health.
Changes use their own exclusive lock and bounded atomic root-owned 0644 writes.
"""
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

import yaml

from boxmunge import plugin_policy
from boxmunge.closed_manifest import check_fields
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.plugin_access import consent_lock
from boxmunge.plugin_policy import AccessUnavailable, SENSITIVE_READS

FILE_NAME = "plugin-root-flags.yml"
LOCK_NAME = "plugin-root-flags.lock"


def _read_name(read):
    if not isinstance(read, str) or read not in SENSITIVE_READS:
        raise ValueError("Sensitive read must be project.logs or security.project.")


@dataclass(frozen=True)
class RootFlags:
    sensitive: Mapping[str, Mapping[str, frozenset[str]]] = field(default_factory=lambda: MappingProxyType({}))
    security: frozenset[str] = frozenset()

    def __post_init__(self):
        if type(self.sensitive) is not MappingProxyType:
            raise ValueError("Sensitive entries must come from RootFlags.of.")
        for project, plugins in self.sensitive.items():
            validate_storage_project_name(project)
            if type(plugins) is not MappingProxyType:
                raise ValueError("Sensitive entries must come from RootFlags.of.")
            for plugin, reads in plugins.items():
                validate_project_name(plugin)
                if type(reads) is not frozenset:
                    raise ValueError("Sensitive read names must be a frozenset.")
                for read in reads:
                    _read_name(read)
        if type(self.security) is not frozenset:
            raise ValueError("Security plugin names must be a frozenset.")
        for plugin in self.security:
            validate_project_name(plugin)

    @classmethod
    def of(cls, sensitive=None, security=()):
        """Make immutable flags from {project: {plugin: [read names]}}."""
        entries = {}
        for project, plugins in (sensitive or {}).items():
            validate_storage_project_name(project)
            if not isinstance(plugins, Mapping):
                raise ValueError("Each sensitive project must map plugins to read names.")
            entries[project] = {}
            for plugin, reads in plugins.items():
                validate_project_name(plugin)
                selected = plugin_policy._subset(reads, SENSITIVE_READS, "sensitive reads")
                entries[project][plugin] = selected
        if not isinstance(security, (list, tuple, set, frozenset)):
            raise ValueError("Security must be a list of plugin names.")
        for plugin in security:
            validate_project_name(plugin)
        if len(frozenset(security)) != len(security):
            raise ValueError("Security must not repeat plugin names.")
        return cls(MappingProxyType({project: MappingProxyType(plugins) for project, plugins in entries.items()}),
                   frozenset(security))

    @classmethod
    def load(cls, paths, *, owner=None):
        try:
            doc = plugin_policy._read_document(paths, FILE_NAME, owner=owner)
            if doc is None:
                return cls()
            check_fields(doc, "plugin-root-flags", {"version", "sensitive", "security"})
            if type(doc["version"]) is not int or doc["version"] != 1:
                raise ValueError("plugin-root-flags.version must be 1.")
            if not isinstance(doc["sensitive"], dict):
                raise ValueError("plugin-root-flags.sensitive must be a mapping.")
            if not isinstance(doc["security"], list):
                raise ValueError("plugin-root-flags.security must be a list of plugin names.")
            for plugins in doc["sensitive"].values():
                if not isinstance(plugins, dict) or any(not isinstance(reads, list) for reads in plugins.values()):
                    raise ValueError("Sensitive projects must map plugin names to lists of read names.")
            return cls.of(doc["sensitive"], doc["security"])
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(f"{FILE_NAME} is unavailable: {exc}. Root: repair it by hand, or remove config/{FILE_NAME} to clear every flag, then retry.") from exc

    def permits_sensitive(self, project, plugin, read):
        return read in SENSITIVE_READS and read in self.sensitive.get(project, {}).get(plugin, ())

    @classmethod
    def _change(cls, paths, mutate):
        try:
            with consent_lock(paths, LOCK_NAME):
                flags = cls.load(paths)
                sensitive = {project: {plugin: set(reads) for plugin, reads in plugins.items()}
                             for project, plugins in flags.sensitive.items()}
                security = set(flags.security)
                mutate(sensitive, security)
                result = cls.of(sensitive, security)
                doc = {"version": 1, "sensitive": {
                    project: {plugin: sorted(reads) for plugin, reads in plugins.items()}
                    for project, plugins in result.sensitive.items()}, "security": sorted(result.security)}
                body = yaml.safe_dump(doc, sort_keys=True).encode("utf-8")
                if len(body) > plugin_policy.MAX_BYTES:
                    raise ValueError("Root flags exceed 64 KiB. Remove unused entries before adding more.")
                atomic_write_bytes(paths.config / FILE_NAME, body, mode=0o644,
                                   owner=(plugin_policy.OWNER, plugin_policy.GROUP), refuse_link=True)
                return result
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(f"{FILE_NAME} could not be changed: {exc}. Root: repair config/{FILE_NAME} by hand, or remove it to clear every flag, then retry.") from exc

    @classmethod
    def grant_sensitive(cls, paths, project, plugin, read):
        validate_storage_project_name(project)
        validate_project_name(plugin)
        _read_name(read)
        def mutate(sensitive, security):
            sensitive.setdefault(project, {}).setdefault(plugin, set()).add(read)
        return cls._change(paths, mutate)

    @classmethod
    def revoke_sensitive(cls, paths, project, plugin, read):
        validate_storage_project_name(project)
        validate_project_name(plugin)
        _read_name(read)
        def mutate(sensitive, security):
            if project in sensitive and plugin in sensitive[project]:
                sensitive[project][plugin].discard(read)
                if not sensitive[project][plugin]:
                    del sensitive[project][plugin]
                if not sensitive[project]:
                    del sensitive[project]
        return cls._change(paths, mutate)

    @classmethod
    def set_security(cls, paths, plugin, on):
        validate_project_name(plugin)
        if type(on) is not bool:
            raise ValueError("Security flag must be a boolean.")
        def mutate(sensitive, security):
            security.add(plugin) if on else security.discard(plugin)
        return cls._change(paths, mutate)

    @classmethod
    def entries_naming_plugin(cls, paths, plugin):
        """Return sensitive project references and whether the security flag is set."""
        validate_project_name(plugin)
        flags = cls.load(paths)
        return {"sensitive": sorted(project for project, plugins in flags.sensitive.items() if plugin in plugins),
                "security": plugin in flags.security}

    @classmethod
    def clear_project(cls, paths, project):
        validate_storage_project_name(project)
        return cls._change(paths, lambda sensitive, security: sensitive.pop(project, None))

    @classmethod
    def clear_plugin(cls, paths, plugin):
        validate_project_name(plugin)
        def mutate(sensitive, security):
            security.discard(plugin)
            for project in list(sensitive):
                sensitive[project].pop(plugin, None)
                if not sensitive[project]:
                    del sensitive[project]
        return cls._change(paths, mutate)
