# SPDX-License-Identifier: Apache-2.0
"""Read root-owned plugin registrations. Requests cannot supply grants."""
from __future__ import annotations

import os
from dataclasses import dataclass

import yaml

from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.paths import BoxPaths, validate_project_name
from boxmunge.state import StateError


@dataclass(frozen=True)
class PluginGrant:
    name: str
    revision: str
    tier: Tier
    projects: tuple[str, ...] | str
    host: str
    uid: int

    @property
    def principal(self) -> Principal:
        return Principal.plugin(self.name, self.tier)

    def allows(self, project: str | None) -> bool:
        return project is not None and (self.projects == "all" or project in self.projects)


class PluginGrants:
    def __init__(self, paths: BoxPaths, *, owner: int = 0) -> None:
        self.path, self.owner = paths.config / "plugins.yml", owner

    def read(self) -> dict[str, PluginGrant]:
        try:
            fd = open_regular_nofollow(self.path, os.O_RDONLY)
            with os.fdopen(fd, "r") as stream:
                st = os.fstat(stream.fileno())
                if st.st_uid != self.owner or st.st_mode & 0o022:
                    raise ValueError("registrations must be root-owned and not writable by group or others")
                text = stream.read(128 * 1024 + 1)
            if len(text) > 128 * 1024:
                raise ValueError("registration file exceeds 128 KiB")
            doc = yaml.safe_load(text)
            if (not isinstance(doc, dict) or set(doc) != {"version", "plugins"}
                    or type(doc["version"]) is not int or doc["version"] != 1
                    or not isinstance(doc["plugins"], dict) or len(doc["plugins"]) > 128):
                raise ValueError("invalid registration document")
            result = {}
            for name, entry in doc["plugins"].items():
                Principal.plugin(name, Tier.OBSERVE)
                if not isinstance(entry, dict) or set(entry) != {"revision", "grant", "projects", "host", "uid"}:
                    raise ValueError("invalid plugin registration")
                tier = Tier(entry["grant"])
                if tier not in (Tier.OBSERVE, Tier.OPERATE):
                    raise ValueError("plugins may receive only observe or operate")
                projects = entry["projects"]
                if projects != "all":
                    if (not isinstance(projects, list) or not projects or len(projects) > 256
                            or len(projects) != len(set(projects))):
                        raise ValueError("projects must be a nonempty unique list or all")
                    for project in projects:
                        validate_project_name(project)
                    projects = tuple(projects)
                if (not isinstance(entry["revision"], str) or not entry["revision"]
                        or len(entry["revision"]) > 64 or not isinstance(entry["host"], str)
                        or type(entry["uid"]) is not int or not 200000 <= entry["uid"] < 200128):
                    raise ValueError("invalid registration revision, host or uid")
                result[name] = PluginGrant(name, entry["revision"], tier, projects, entry["host"], entry["uid"])
            return result
        except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
            raise StateError(f"Cannot read plugin registrations {self.path}: {exc}. "
                             "The operator must inspect plugin list over SSH.") from exc

    def get(self, name: str) -> PluginGrant:
        grant = self.read().get(name)
        if grant is None:
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin is not installed. The operator must run plugin install.")
        return grant

    def authorize(self, principal: Principal, params: dict) -> PluginGrant:
        grant = self.get(principal.name)
        if principal != grant.principal:
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin grant changed. Reconnect to its API socket.")
        if "project" in params and not grant.allows(params["project"]):
            raise ActionError(ErrorCode.FORBIDDEN, "This project is outside the plugin's grant. Ask the operator to review plugin grants.")
        return grant
