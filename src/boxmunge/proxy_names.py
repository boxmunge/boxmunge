# SPDX-License-Identifier: Apache-2.0
"""The names each compose project holds on the shared boxmunge-proxy network.

Every project's routed services, and each staging copy's, join the one
external network boxmunge-proxy, where Caddy reaches a service by the
alias the overlay gives it: `<compose project>-<service>` (the compose
project is `<project>` for production, `<project>-staging` for staging).
Compose registers more names there than that alias: the service's own name
and its containers' names (`<compose project>-<service>-<n>`), and a
`hostname:` adds one more. Names on that network must be unique to one
project's service, so:

- merged_problems, on the model Compose runs (compose.yml merged with the
  overlay): boxmunge-proxy is its only external network, and only the
  services the overlay routes join it, each with exactly the alias the
  overlay gave it and no hostname of its own, and below every other network
  it joins in gw_priority (PROXY_GW_PRIORITY). Refused at every start: a
  name on the shared network has no harmless form.
- name_problems, across the box: a compose project may not take a name
  that is another one's alias, nor another of its own services' (staging
  and production of one project are two compose projects). The claimant
  is refused by deploy, stage, promote and validate (an installed one
  starts, alerted, installed_config_alert); the alias's owner is warned.
  Each is compared with every deployed production; no staged release is
  read (production never depends on one), so names beginning
  `<project>-staging-` are reserved to staging copies instead.

These messages name the other project and its services to the box's owner. A
project key may not learn of them, so what it runs says ANOTHER instead; its
own names, and what is refused, are the same.

A service's own name is shared by every compose project that routes a
service of that name (`web`, `api`), staging and production of one project
included. Docker (Engine 28 and newer) answers a routed container's lookup
from its networks in gw_priority order, so a bare name resolves on the
project's own networks first; but any name the routed service's own
networks do not carry (a sibling not running, during a deploy or a crash,
or one the project lacks) is answered on the shared network, by every other
project's service of that name. name_problems warns, and a routed service reaches its siblings by
their network-qualified name (see PROJECT_CONVENTIONS).
Unlike the hardening rules, none of this is relaxed by `security.profile: off`.
"""
from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from boxmunge.capabilities import normalise_cap
from boxmunge.identity.caddy_gate import front_name_problem
from boxmunge.log import log_file_only, log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.project_inventory import project_dir_names

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

PROXY_NETWORK = "boxmunge-proxy"
# A routed service's gw_priority on boxmunge-proxy. Below the default 0 of
# every network the project declares, so those answer DNS lookups first and
# carry the container's default route (one that cannot, an internal
# network, is passed over for the route).
PROXY_GW_PRIORITY = -1
STAGING_SUFFIX = "-staging"
ANOTHER = "another project on this box"
_WHY = ("Compose gives each routed service its own name and its containers' names "
        "on that network")


def routed_services(manifest: dict[str, Any]) -> tuple[str, ...]:
    """The manifest services the overlay attaches to boxmunge-proxy."""
    services = manifest.get("services")
    return tuple(sorted(str(name) for name, svc in services.items()
                        if isinstance(svc, dict) and svc.get("routes"))
                 ) if isinstance(services, dict) else ()


@dataclass(frozen=True)
class Holder:
    """One compose project on boxmunge-proxy: `label` names it in messages,
    `prefix` is its compose project name, `services` its routed services,
    `project` the boxmunge project it is production or staging of."""
    label: str
    prefix: str
    services: tuple[str, ...]
    project: str

    def alias(self, service: str) -> str:
        return f"{self.prefix}-{service}"

    def holds(self, service: str, name: str) -> bool:
        """Compose gives `service` this name on the network: its alias, its
        own name, or one of its containers' names."""
        stem = f"{self.prefix}-{service}-"
        return name in (service, self.alias(service)) or (
            name.startswith(stem) and re.fullmatch(r"[0-9]+", name[len(stem):]) is not None)

    def holder_of(self, name: str, *, besides: str | None = None) -> str | None:
        return next((s for s in self.services if s != besides and self.holds(s, name)), None)


def holder(project: str, manifest: dict[str, Any], *, staging: bool) -> Holder:
    label = f"the staging copy of {project}" if staging else f"project {project}"
    prefix = project + STAGING_SUFFIX if staging else project
    return Holder(label, prefix, routed_services(manifest), project)


class NameCheck(NamedTuple):
    """`refused`: names a compose project would take from another (or from
    another service of its own). `warnings`: names it owns that another
    holds, and service names it shares with another compose project."""
    refused: list[str]
    warnings: list[str]


def name_problems(mine: Holder, others: list[Holder], *, for_key: bool = False) -> NameCheck:
    """Compare the names `mine` holds on boxmunge-proxy with `others`'. The
    claimant is refused: the side whose service or container name is the
    other's alias, or, for equal aliases (two projects whose names overlap),
    the one checked second. The alias's owner is only warned. `for_key`: for a
    project key, which is not told who holds the other name."""
    check = NameCheck([], [])

    def hidden(other: Holder) -> bool:
        return for_key and other.project != mine.project

    for svc in mine.services:
        alias = mine.alias(svc)
        own = mine.holder_of(alias, besides=svc)
        if own is not None:
            check.refused.append(
                f"routed service {svc} is reached as {alias} on {PROXY_NETWORK}, a name "
                f"routed service {own} of the same project also holds there ({_WHY}). "
                f"Rename one of the two services.")
        for other in others:
            held = other.holder_of(alias)
            if held is not None and other.alias(held) == alias:
                check.refused.append(
                    f"routed service {svc} would be reached as {alias} on {PROXY_NETWORK}, "
                    f"which is already the alias of a service of {ANOTHER}. "
                    f"Rename the service." if hidden(other) else
                    f"routed service {svc} would be reached as {alias} on {PROXY_NETWORK}, "
                    f"which is already {other.label}'s alias for its service {held}. "
                    f"Rename the service.")
            elif held is not None:
                check.warnings.append(
                    f"routed service {svc} is reached as {alias} on {PROXY_NETWORK}, a name "
                    f"a routed service of {ANOTHER} also holds there ({_WHY}). Names "
                    f"on the shared proxy network must be unique to one project: ask the "
                    f"box's owner to have that service renamed." if hidden(other) else
                    f"routed service {svc} is reached as {alias} on {PROXY_NETWORK}, a name "
                    f"{other.label}'s routed service {held} also holds there ({_WHY}). Names "
                    f"on the shared proxy network must be unique to one project: have that "
                    f"service renamed.")
    for other in others:
        for other_svc in other.services:
            alias = other.alias(other_svc)
            held = mine.holder_of(alias)
            if held is not None and mine.alias(held) != alias:
                check.refused.append(
                    f"routed service {held} would hold a name on {PROXY_NETWORK} ({_WHY}) "
                    f"by which a service of {ANOTHER} is reached. Rename the service."
                    if hidden(other) else
                    f"routed service {held} would hold the name {alias} on {PROXY_NETWORK} "
                    f"({_WHY}), which is how {other.label}'s service {other_svc} is "
                    f"reached. Rename the service.")
        # A project's staging copy routes the services its production does.
        shared = sorted(set(mine.services) & set(other.services))
        if shared and other.project != mine.project:
            whose = f"those of {ANOTHER}" if for_key else f"{other.label}'s"
            check.warnings.append(
                f"routed service(s) {', '.join(shared)} share their names with "
                f"{whose} on {PROXY_NETWORK}. A routed service's bare-name "
                f"lookup is answered by its own project's networks first, but any name "
                f"they do not carry (a sibling not running, say) resolves to the other's. "
                f"Call siblings as "
                f"<service>.{mine.prefix}_default.")
    if for_key:   # several projects' messages may now read the same
        return NameCheck(*(list(dict.fromkeys(found)) for found in check))
    return check


# Manifests already reported unreadable by this process: each is reported once.
_REPORTED: set[Path] = set()


def _load(paths: BoxPaths, path: Path, *, hidden: bool) -> dict[str, Any] | None:
    """The manifest at `path`; None when nothing is there, or when it cannot
    be read: that project's names are then not compared (logged and printed
    once per process), and no other project is refused for it. `hidden`: the
    path and the reason, which quotes the file, go to the box's log alone."""
    try:
        return load_manifest(path)
    except ManifestError as e:
        if os.path.lexists(path) and path not in _REPORTED:
            _REPORTED.add(path)
            warning = (f"the names {path}'s routed services hold on {PROXY_NETWORK} are "
                       f"not compared: {e}")
            if hidden:
                print(f"  WARN: the names that {ANOTHER} holds on {PROXY_NETWORK} are not "
                      f"compared: its manifest cannot be read. Ask the box's owner to look "
                      f"at the box's log.", file=sys.stderr)
                with log_file_only(paths):
                    log_warning("proxy-names", warning, paths)
            else:
                print(f"  WARN: {warning}", file=sys.stderr)
                log_warning("proxy-names", warning, paths)
        return None


def _deployed(paths: BoxPaths) -> list[str]:
    names = []
    for name in project_dir_names(paths):
        try:
            validate_project_name(name, paths=paths)
        except InvalidProjectName:
            continue  # not a project's directory (doctor reports it)
        names.append(name)
    return names


def box_holders(paths: BoxPaths, project: str, *, staging: bool,
                for_key: bool = False) -> list[Holder]:
    """Production of every deployed project that routes services, as its
    manifest stands, except `project`'s own when that is the one checked.
    No staged release is read: a staged manifest is the slot's alone, and
    what production does never depends on it; staging's names are kept
    apart by staging_namespace_problems instead."""
    holders = []
    for name in _deployed(paths):
        if name != project or staging:
            manifest = _load(paths, paths.project_manifest(name),
                             hidden=for_key and name != project)
            if manifest is not None:
                holders.append(holder(name, manifest, staging=False))
    return [h for h in holders if h.services]


def staging_namespace_problems(mine: Holder, projects: Iterable[str], *,
                               for_key: bool = False) -> list[str]:
    """Names `<project>-staging-...` are each project's staging copy's
    aliases. No routed service's own name may begin so, nor a production
    alias (a service named `staging-...`), whatever is staged now."""
    problems = []
    for svc in mine.services:
        names = [svc] if mine.prefix.endswith(STAGING_SUFFIX) else [svc, mine.alias(svc)]
        for name in names:
            owner = next((q for q in sorted(projects) if name.startswith(f"{q}-staging-")),
                         None)
            if owner is not None:
                problems.append(
                    f"routed service {svc} would hold the name {name} on {PROXY_NETWORK}, "
                    f"which is kept for the staging copy of {ANOTHER}. Names on the shared "
                    f"proxy network must be unique to one project. Rename the service."
                    if for_key and owner != mine.project else
                    f"routed service {svc} would hold the name {name} on {PROXY_NETWORK}; "
                    f"names beginning {owner}-staging- are the aliases of {owner}'s staging "
                    f"copy, and names on the shared proxy network must be unique to one "
                    f"project. Rename the service.")
                break
    return problems


def box_name_check(paths: BoxPaths, project: str, manifest: dict[str, Any], *,
                   staging: bool) -> NameCheck:
    """name_problems of `project`'s production (or staging) with `manifest`,
    against every deployed project's production, and the staging namespace
    rule against every deployed project. In the words for whoever asked."""
    from boxmunge.access.caller import for_project_key   # it imports the release core
    mine, for_key = holder(project, manifest, staging=staging), for_project_key()
    check = name_problems(mine, box_holders(paths, project, staging=staging, for_key=for_key),
                          for_key=for_key)
    check.refused.extend(staging_namespace_problems(mine, {project, *_deployed(paths)},
                                                    for_key=for_key))
    return check


def hostname_problems(services: Any, routed: Iterable[str]) -> list[str]:
    """A routed service's `hostname` is one more name on boxmunge-proxy, any
    name it likes; only its own service name adds nothing."""
    services = services if isinstance(services, dict) else {}
    return [f"service {name}: hostname {svc['hostname']!r} would be one more name the "
            f"routed service holds on {PROXY_NETWORK}, and names on the shared proxy network "
            f"must be unique to one project. Remove hostname: (the service is reached by its "
            f"service name)."
            for name in sorted(set(routed))
            if isinstance(svc := services.get(name), dict)
            and svc.get("hostname") not in (None, name)]


def merged_problems(model: dict[str, Any], mine: Holder, *,
                    tolerated: list[str] | None = None) -> list[str]:
    """What the merged model Compose runs places on boxmunge-proxy beyond
    the overlay's aliases for `mine`'s routed services, or on any other
    external network. Capability opt-ins are appended to `tolerated` for an
    installed start; deploys omit it and refuse them. Network names and
    aliases are never tolerated."""
    problems: list[str] = []
    networks = model.get("networks")
    proxy_keys: set[str] = set()
    for key, decl in (networks.items() if isinstance(networks, dict) else ()):
        decl = decl if isinstance(decl, dict) else {}
        if not decl.get("external"):
            continue
        if key == PROXY_NETWORK and decl.get("name", PROXY_NETWORK) == PROXY_NETWORK:
            proxy_keys.add(key)
            continue
        problems.append(
            f"network {key!r} (named {decl.get('name', key)!r}) is external in the model "
            f"the project runs; only {PROXY_NETWORK}, which boxmunge attaches, may be. "
            f"Remove it from compose.yml.")
    services = model.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        joined = svc.get("networks") if isinstance(svc, dict) else None
        for net, cfg in (joined.items() if isinstance(joined, dict) else ()):
            if net not in proxy_keys:
                continue
            aliases = cfg.get("aliases") if isinstance(cfg, dict) else None
            if name not in mine.services:
                problems.append(
                    f"service {name} joins {PROXY_NETWORK} in the model the project runs, "
                    f"but boxmunge routes no such service. Remove {PROXY_NETWORK} from "
                    f"its networks in compose.yml.")
            elif clash := [p for p in map(front_name_problem, (name, mine.alias(name))) if p]:
                problems += [f"service {name}: {p}" for p in clash]
            elif set(aliases or ()) != {mine.alias(name)}:
                problems.append(
                    f"service {name} has the aliases {sorted(aliases or ())} on "
                    f"{PROXY_NETWORK} in the model the project runs; boxmunge gives it "
                    f"{mine.alias(name)} alone. Remove the other aliases from compose.yml.")
            else:
                problems += _priority_problems(name, cfg, joined, proxy_keys)
    raw = raw_network_problems(services, mine.services)
    if tolerated is not None:
        tolerated.extend(raw)
        raw = []
    return problems + hostname_problems(services, mine.services) + raw


# A service on the shared boxmunge-proxy bridge with these could forge
# packets there (ARP or IP spoofing) and answer for another project's
# services. "ALL" grants both.
_SPOOFING_CAPS = frozenset({"NET_RAW", "NET_ADMIN", "ALL"})


def proxy_namespace_services(services: Any, routed: Iterable[str]) -> set[str]:
    """Routed services and the transitive closure of their namespace sharers."""
    services = services if isinstance(services, dict) else {}
    joined = set(routed)
    while True:
        more = {name for name, svc in services.items() if isinstance(svc, dict)
                and isinstance(mode := svc.get("network_mode"), str)
                and mode.startswith("service:") and mode.removeprefix("service:") in joined}
        if more <= joined:
            return joined
        joined.update(more)


def raw_network_problems(services: Any, routed: Iterable[str]) -> list[str]:
    """Routed services may not hold NET_RAW or NET_ADMIN: they share
    boxmunge-proxy with every other project's routed services. Internal
    services outside that namespace keep them on their own networks."""
    services = services if isinstance(services, dict) else {}
    problems = []
    for name in sorted(proxy_namespace_services(services, routed)):
        svc = services.get(name)
        if isinstance(svc, dict) and svc.get("privileged"):
            problems.append(
                f"service {name}: privileged mode grants NET_RAW and NET_ADMIN on "
                f"{PROXY_NETWORK}, which it shares with other projects. Remove privileged: "
                f"true from compose.yml; use an internal service on its own network if needed.")
        caps = svc.get("cap_add") if isinstance(svc, dict) else None
        held = sorted({normalise_cap(c) for c in caps or () if isinstance(c, str)}
                      & _SPOOFING_CAPS) if isinstance(caps, list) else []
        if held:
            problems.append(
                f"service {name} adds {', '.join(held)}, but it is routed, so it shares "
                f"{PROXY_NETWORK} with every other project's routed services, where these "
                f"capabilities could forge traffic for them. Remove them from cap_add (in "
                f"compose.yml or the manifest's security.cap_add). For ping in a health "
                f"check none is needed: Docker allows unprivileged ICMP by default.")
    return problems


def _gw_priority(cfg: Any) -> Any:
    return cfg.get("gw_priority", 0) if isinstance(cfg, dict) else 0


def _above_proxy(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > PROXY_GW_PRIORITY


def _priority_problems(name: str, proxy_cfg: Any, joined: dict[str, Any],
                       proxy_keys: set[str]) -> list[str]:
    """A routed service's own networks must come before boxmunge-proxy in
    gw_priority: Docker asks them first for a name, so a sibling's bare
    name resolves to the project's own service, not another project's."""
    found = _gw_priority(proxy_cfg)
    if found != PROXY_GW_PRIORITY or isinstance(found, bool):
        return [f"service {name} has gw_priority {found!r} on {PROXY_NETWORK} in the model "
                f"the project runs; boxmunge gives it {PROXY_GW_PRIORITY}, so the project's "
                f"own networks answer its name lookups first. Its compose.boxmunge.yml was "
                f"written before that rule; a redeploy (for a staging copy, a new stage) "
                f"rewrites it."]
    return [f"service {name}: network {net!r} has gw_priority {_gw_priority(cfg)!r}, which "
            f"must be a whole number above {PROXY_GW_PRIORITY} ({PROXY_NETWORK}'s), so the "
            f"project's own networks answer its name lookups first. Remove gw_priority "
            f"from that network in compose.yml."
            for net, cfg in sorted(joined.items())
            if net not in proxy_keys and not _above_proxy(_gw_priority(cfg))]
