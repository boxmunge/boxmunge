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
  overlay gave it and no hostname of its own. Refused at every start: a
  name on the shared network has no harmless form.
- name_problems, across the box: a compose project may not take a name
  that is another one's alias, nor another of its own services' (staging
  and production of one project are two compose projects). The claimant
  is refused by deploy, stage, promote and validate (an installed one
  starts, alerted, installed_config_alert); the alias's owner is warned.

A service's own name is shared by every compose project that routes a
service of that name (`web`, `api`), staging and production of one project
included: name_problems warns, and a routed service reaches its siblings
by their network-qualified name (see PROJECT_CONVENTIONS).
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

from boxmunge.log import log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.project_inventory import project_dir_names
from boxmunge.staged_release import has_slot, release_dir, slot_dir

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

PROXY_NETWORK = "boxmunge-proxy"
STAGING_SUFFIX = "-staging"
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


def name_problems(mine: Holder, others: list[Holder]) -> NameCheck:
    """Compare the names `mine` holds on boxmunge-proxy with `others`'. The
    claimant is refused: the side whose service or container name is the
    other's alias, or, for equal aliases (two projects whose names overlap),
    the one checked second. The alias's owner is only warned."""
    check = NameCheck([], [])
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
                    f"which is already {other.label}'s alias for its service {held}. "
                    f"Rename the service.")
            elif held is not None:
                check.warnings.append(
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
                    f"routed service {held} would hold the name {alias} on {PROXY_NETWORK} "
                    f"({_WHY}), which is how {other.label}'s service {other_svc} is "
                    f"reached. Rename the service.")
        # A project's staging copy routes the services its production does.
        shared = sorted(set(mine.services) & set(other.services))
        if shared and other.project != mine.project:
            check.warnings.append(
                f"routed service(s) {', '.join(shared)} share their names with "
                f"{other.label}'s on {PROXY_NETWORK}, where a bare-name lookup from a "
                f"routed service resolves to both. Call siblings as "
                f"<service>.{mine.prefix}_default.")
    return check


# Manifests already reported unreadable by this process: each is reported once.
_REPORTED: set[Path] = set()


def _load(paths: BoxPaths, path: Path) -> dict[str, Any] | None:
    """The manifest at `path`; None when nothing is there, or when it cannot
    be read: that project's names are then not compared (logged and printed
    once per process), and no other project is refused for it."""
    try:
        return load_manifest(path)
    except ManifestError as e:
        if os.path.lexists(path) and path not in _REPORTED:
            _REPORTED.add(path)
            warning = (f"the names {path}'s routed services hold on {PROXY_NETWORK} are "
                       f"not compared: {e}")
            print(f"  WARN: {warning}", file=sys.stderr)
            log_warning("proxy-names", warning, paths)
        return None


def box_holders(paths: BoxPaths, project: str, *, staging: bool) -> list[Holder]:
    """Every other compose project on the box that routes services:
    production of each deployed project and each staged copy, as their
    manifests stand, except the environment of `project` being checked."""
    holders: list[Holder] = []
    for name in project_dir_names(paths):
        try:
            validate_project_name(name)
        except InvalidProjectName:
            continue  # not a project's directory (doctor reports it)
        if name != project or staging:
            manifest = _load(paths, paths.project_manifest(name))
            if manifest is not None:
                holders.append(holder(name, manifest, staging=False))
        if (name != project or not staging) and has_slot(paths, name):
            manifest = _load(paths, release_dir(slot_dir(paths, name)) / "manifest.yml")
            if manifest is not None:
                holders.append(holder(name, manifest, staging=True))
    return [h for h in holders if h.services]


def box_name_check(paths: BoxPaths, project: str, manifest: dict[str, Any], *,
                   staging: bool) -> NameCheck:
    """name_problems of `project`'s production (or staging) with `manifest`,
    against every other compose project on the box."""
    return name_problems(holder(project, manifest, staging=staging),
                         box_holders(paths, project, staging=staging))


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


def merged_problems(model: dict[str, Any], mine: Holder) -> list[str]:
    """What the merged model Compose runs places on boxmunge-proxy beyond
    the overlay's aliases for `mine`'s routed services, or on any other
    external network."""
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
            elif set(aliases or ()) != {mine.alias(name)}:
                problems.append(
                    f"service {name} has the aliases {sorted(aliases or ())} on "
                    f"{PROXY_NETWORK} in the model the project runs; boxmunge gives it "
                    f"{mine.alias(name)} alone. Remove the other aliases from compose.yml.")
    return problems + hostname_problems(services, mine.services)
