# SPDX-License-Identifier: Apache-2.0
"""Box consent from the access file, and pure project/plugin access resolution.

AccessUnavailable means access must be denied. A3 must surface the error in
health, including missing consent; it must not replace it with empty consent
or defaults. Box-wide actions need separate root-held per-plugin enablement
and are always refused here, regardless of project or wildcard consent.
Named security operations use separate root-held per-plugin flags.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar, Mapping

from boxmunge.access import plugin_grants
from boxmunge.access.ids import AccessFileError
from boxmunge.access.store import change, load_view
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
        try:
            return cls.in_force(load_view(paths, owner=owner))
        except (OSError, ValueError) as exc:
            raise AccessUnavailable(str(exc)) from exc

    @classmethod
    def in_force(cls, view):
        """The consent tiers among the plugin grants of an access view."""
        entries = {}
        for project, plugin, grant in plugin_grants.in_force(view):
            if grant.tier is not None:
                entries.setdefault(project, {})[plugin] = ConsentEntry(grant.tier, grant.origin)
        return cls.of(entries)

    @classmethod
    def create_empty(cls, paths):
        """Create first-install access state under the mutation lock; retain existing state."""
        return cls._change(paths, lambda change: None)

    @classmethod
    def _change(cls, paths, mutate):
        try:
            return cls.in_force(change(paths, mutate))
        except (AccessFileError, FileNotFoundError) as exc:
            raise AccessUnavailable(str(exc)) from exc

    @classmethod
    def add(cls, paths, project, plugin, tier, origin):
        check_project(project)
        validate_project_name(plugin)
        entry = ConsentEntry(tier, origin)
        return cls._change(paths, lambda work: plugin_grants.set_tier(work, paths, project, plugin, entry.tier, entry.origin))

    @classmethod
    def add_if_absent(cls, paths, project, plugin, tier, origin):
        """Add the entry only if `plugin` has none for `project`, decided under
        the consent lock so a concurrent grant is never replaced. Whether it was added."""
        check_project(project)
        validate_project_name(plugin)
        entry, added = ConsentEntry(tier, origin), []
        def mutate(work):
            held = plugin_grants.find(work.access, project, plugin)
            if held is None or held.tier is None:
                plugin_grants.set_tier(work, paths, project, plugin, entry.tier, entry.origin)
                added.append(True)
        cls._change(paths, mutate)
        return bool(added)

    @classmethod
    def remove(cls, paths, project, plugin):
        check_project(project)
        validate_project_name(plugin)
        return cls._change(paths, lambda work: plugin_grants.set_tier(work, paths, project, plugin, None, None))

    @classmethod
    def clear_project(cls, paths, project):
        """End the project's enrolment, and every grant on it with it."""
        check_project(project)
        return cls._change(paths, lambda work: plugin_grants.end_project(work, project))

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
