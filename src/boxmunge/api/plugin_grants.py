# SPDX-License-Identifier: Apache-2.0
"""Read root-owned plugin registrations. Requests cannot supply grants."""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass

import yaml

from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.plugin_grant_map import registration
from boxmunge.plugin_manifest import validate_release


@dataclass(frozen=True)
class PluginGrant:
    name: str
    revision: str
    project_tiers: dict[str, Tier]
    all_tier: Tier | None
    host: str
    uid: int
    release: dict | None = None
    phase: str = "active"
    data_limit_bytes: int | None = None
    security_view: bool = False

    @property
    def principal(self) -> Principal:
        return Principal.plugin(self.name)

    def allows(self, project: str | None) -> bool:
        return project is not None and self.tier_for(project) is not None

    def tier_for(self, project):
        if project is None:
            return min([*self.project_tiers.values(), *([self.all_tier] if self.all_tier else [])], key=lambda t: t.rank, default=None)
        return self.project_tiers.get(project, self.all_tier)

    def require(self, tier, project=None):
        actual = self.tier_for(project)
        if actual is None or actual.rank < tier.rank:
            raise ActionError(ErrorCode.FORBIDDEN, f"This plugin has no {tier.value} grant for {project or 'this box-wide action'}. Ask the operator to review plugin grants.")

    def registration(self):
        return {"grant": {name: tier.value for name, tier in self.project_tiers.items()},
                **({"all": self.all_tier.value} if self.all_tier else {})}


class PluginGrants:
    def __init__(self, paths: BoxPaths, *, owner: int = 0) -> None:
        self.path, self.owner = paths.config / "plugins.yml", owner

    def read(self, *, fd=None) -> dict[str, PluginGrant]:
        """Read a checked file, optionally borrowing the cache's opened descriptor."""
        try:
            opened = open_regular_nofollow(self.path, os.O_RDONLY) if fd is None else os.dup(fd)
            with os.fdopen(opened, "r") as stream:
                st = os.fstat(stream.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise ValueError("registrations must be a plain regular file with one link")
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
                Principal.plugin(name)
                if (not isinstance(entry, dict) or not {"revision", "grant", "host", "uid"} <= set(entry)
                        or set(entry) - {"revision", "grant", "all", "host", "uid", "release", "phase", "data_limit_bytes", "security_view"}):
                    raise ValueError("invalid plugin registration")
                if entry.get("release") is not None and not isinstance(entry["release"], dict):
                    raise ValueError("invalid release")
                validate_release(entry.get("release"))
                registration(entry["grant"], entry.get("all"), role=(entry.get("release") or {}).get("role", "ui"))
                tiers = {project: Tier(tier) for project, tier in entry["grant"].items()}
                default = Tier(entry["all"]) if "all" in entry else None
                if (not isinstance(entry["revision"], str) or not entry["revision"]
                        or len(entry["revision"]) > 64 or not isinstance(entry["host"], str)
                        or type(entry["uid"]) is not int or not 62000 <= entry["uid"] < 62128):
                    raise ValueError("invalid registration revision, host or uid")
                release, phase = entry.get("release"), entry.get("phase", "active")
                if phase not in ("installing", "active", "failed", "removing") or (release is not None and not isinstance(release, dict)):
                    raise ValueError("invalid plugin release or install phase")
                data_limit = entry.get("data_limit_bytes")
                if "data_limit_bytes" in entry:
                    from boxmunge.plugin_storage import limit
                    limit(data_limit)
                    if not isinstance(release, dict) or (release.get("kind", "registry") == "registry" and not isinstance(release.get("publisher"), dict)):
                        raise ValueError("plugin data requires a pinned publisher")
                if type(entry.get("security_view", False)) is not bool:
                    raise ValueError("security_view must be boolean")
                result[name] = PluginGrant(name, entry["revision"], tiers, default, entry["host"], entry["uid"], release, phase, data_limit, entry.get("security_view", False))
            if len({g.uid for g in result.values()}) != len(result) or len({g.host for g in result.values()}) != len(result):
                raise ValueError("plugin UIDs and UI hosts must be unique")
            return result
        except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
            raise StateError(f"Cannot read plugin registrations {self.path}: {exc}. "
                             "The operator must inspect plugin list over SSH.") from exc

    def get(self, name: str) -> PluginGrant:
        grant = self.read().get(name)
        if grant is None:
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin is not installed. The operator must run plugin install.")
        if grant.phase != "active":
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin installation is not active. Inspect plugin list over SSH and retry its install or removal.")
        return grant

    def authorize(self, principal: Principal, params: dict) -> PluginGrant:
        grant = self.get(principal.name)
        if principal != grant.principal:
            raise ActionError(ErrorCode.FORBIDDEN, "Plugin grant changed. Reconnect to its API socket.")
        if "project" in params and not grant.allows(params["project"]):
            raise ActionError(ErrorCode.FORBIDDEN, "This project is outside the plugin's grant. Ask the operator to review plugin grants.")
        return grant


def require_security(grant):
    if not grant.security_view:
        raise ActionError(ErrorCode.FORBIDDEN, "This plugin needs security_view. The operator must explicitly grant it over SSH.")


def require_session_end(grant):
    require_security(grant)
    if grant.all_tier is not Tier.OPERATE or any(tier is not Tier.OPERATE for tier in grant.project_tiers.values()):
        raise ActionError(ErrorCode.FORBIDDEN,
                          "Ending sessions requires operate: all with no observe-only overrides, plus security_view. "
                          "Ask the operator to review plugin grants.")
