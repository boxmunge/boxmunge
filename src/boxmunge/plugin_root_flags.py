# SPDX-License-Identifier: Apache-2.0
"""Root-held sensitive reads and security flags, separate from project consent.

They are the `reads` and `flags` of the plugins in the access file. An absent
file grants nothing. Unsafe or corrupt state raises AccessUnavailable; callers
must deny access and surface the error in health.
"""
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from boxmunge import plugin_policy
from boxmunge.access import plugin_grants
from boxmunge.access.schema import READS
from boxmunge.access.store import change, load_view
from boxmunge.paths import validate_project_name, validate_storage_project_name
from boxmunge.plugin_policy import AccessUnavailable, SENSITIVE_READS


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
            return cls.in_force(load_view(paths, owner=owner))
        except FileNotFoundError:
            return cls()
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(str(exc)) from exc

    @classmethod
    def in_force(cls, view):
        """The sensitive reads and security flags among an access view's plugins."""
        sensitive = {}
        for project, plugin, grant in plugin_grants.in_force(view):
            if grant.reads:
                sensitive.setdefault(project, {})[plugin] = [READS[read] for read in grant.reads]
        return cls.of(sensitive, plugin_grants.security_plugins(view))

    def permits_sensitive(self, project, plugin, read):
        return read in SENSITIVE_READS and read in self.sensitive.get(project, {}).get(plugin, ())

    @classmethod
    def _change(cls, paths, mutate):
        try:
            return cls.in_force(change(paths, mutate))
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(str(exc)) from exc

    @classmethod
    def grant_sensitive(cls, paths, project, plugin, read):
        return cls._set_read(paths, project, plugin, read, True)

    @classmethod
    def revoke_sensitive(cls, paths, project, plugin, read):
        return cls._set_read(paths, project, plugin, read, False)

    @classmethod
    def _set_read(cls, paths, project, plugin, read, on):
        validate_storage_project_name(project)
        validate_project_name(plugin)
        _read_name(read)
        return cls._change(paths, lambda work: plugin_grants.set_read(work, paths, project, plugin, read, on))

    @classmethod
    def set_security(cls, paths, plugin, on):
        validate_project_name(plugin)
        if type(on) is not bool:
            raise ValueError("Security flag must be a boolean.")
        return cls._change(paths, lambda work: plugin_grants.set_security(work, paths, plugin, on))

    @classmethod
    def entries_naming_plugin(cls, paths, plugin):
        """Return sensitive project references and whether the security flag is set."""
        validate_project_name(plugin)
        flags = cls.load(paths)
        return {"sensitive": sorted(project for project, plugins in flags.sensitive.items() if plugin in plugins),
                "security": plugin in flags.security}

    @classmethod
    def clear_plugin(cls, paths, plugin):
        """Turn the security flag off and end every sensitive read of this plugin."""
        validate_project_name(plugin)
        return cls._change(paths, lambda work: plugin_grants.clear_reads(work, paths, plugin))
