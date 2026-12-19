# SPDX-License-Identifier: Apache-2.0
"""Which project serves which domain on this box.

The source is each project's manifest `hosts`, the list caddy.py renders the
production site block from. While a project's staging site is up (its
staging Caddy site file exists), the staged release's hosts are served too,
each prefixed `staging.` (caddy.generate_staging_caddy_config).

Projects come from project_inventory: a DAMAGED project (no manifest, but
deployed before) and a deployed one whose manifest cannot be read are listed
with the problem, never left out; projects awaiting their first deploy
serve nothing and are not listed.

Lookup compares names lowercased with one trailing dot removed. An exact
host beats a wildcard host; a wildcard `*.example.com` matches a name one
label below it, as Caddy does. A wildcard answer stands only while every
other project's domains are known (wildcard_trusted).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.project_inventory import Inventory, classify, damaged_detail, project_dir_names
from boxmunge.staged_release import release_dir, slot_dir

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

PRODUCTION = "production"
STAGING = "staging"
ENVIRONMENTS = (PRODUCTION, STAGING)
STAGING_PREFIX = "staging."
# A project's inventory as this listing reports it.
DEPLOYED, DAMAGED, UNREADABLE = "deployed", "damaged", "unreadable"
STATES = (DEPLOYED, DAMAGED, UNREADABLE)
EXACT, WILDCARD = "exact", "wildcard"


# A domain name as a lookup takes one: letters, digits, _, - and dots, and *
# for a wildcard; case and one trailing dot are ignored (normalise).
DOMAIN_PATTERN = r"[A-Za-z0-9*_-][A-Za-z0-9*_.-]{0,252}"


def normalise(name: str) -> str:
    """A domain as compared here: lowercase, one trailing dot removed."""
    lowered = name.strip().lower()
    return lowered[:-1] if lowered.endswith(".") else lowered


@dataclass(frozen=True)
class Domain:
    name: str          # as the manifest wrote it (staging: with the prefix)
    project: str
    environment: str   # PRODUCTION or STAGING

    @property
    def wildcard(self) -> bool:
        return self.name.startswith("*.")


@dataclass(frozen=True)
class ProjectDomains:
    project: str
    state: str                  # DEPLOYED, DAMAGED or UNREADABLE
    problem: str | None         # why some or all of its domains are unknown
    domains: tuple[Domain, ...]


@dataclass(frozen=True)
class Match:
    domain: Domain
    via: str   # EXACT or WILDCARD


def _hosts(path: Any) -> list[str]:
    """The `hosts` of the manifest at *path*. ManifestError when it cannot
    be read or its hosts are not a list of names."""
    hosts = load_manifest(path).get("hosts")
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h for h in hosts):
        raise ManifestError(f"{path}: 'hosts' is not a list of hostnames: {hosts!r}")
    return hosts


def _plugin_project(paths: BoxPaths, name: str) -> bool:
    """Whether *name* is a registered plugin's own project (in any phase,
    a failed install's too): plugin install writes it a manifest with a
    `plugin` block and no `hosts`, as the gate, not Caddy's project site,
    routes its UI host. It serves no project domain. Anything else, or a
    registration that cannot be read, stays unreadable."""
    try:
        manifest = load_manifest(paths.project_manifest(name))
    except ManifestError:
        return False
    plugin = manifest.get("plugin")
    if "hosts" in manifest or not isinstance(plugin, dict) or plugin.get("name") != name:
        return False
    from boxmunge.plugin_store import installed
    from boxmunge.state import StateError
    try:
        return name in installed(paths)
    except (OSError, ValueError, StateError):
        return False


def project_domains(paths: BoxPaths, name: str) -> ProjectDomains:
    """One project's entry, as collect() lists it."""
    if classify(name, paths) is Inventory.DAMAGED:
        return ProjectDomains(name, DAMAGED, damaged_detail(name), ())
    try:
        production = [Domain(h, name, PRODUCTION) for h in _hosts(paths.project_manifest(name))]
    except ManifestError as e:
        if _plugin_project(paths, name):
            return ProjectDomains(name, DEPLOYED, None, ())
        return ProjectDomains(name, UNREADABLE, str(e), ())
    if not os.path.lexists(paths.project_staging_caddy_site(name)):
        return ProjectDomains(name, DEPLOYED, None, tuple(production))
    staged = release_dir(slot_dir(paths, name)) / "manifest.yml"
    try:
        staging = [Domain(STAGING_PREFIX + h, name, STAGING) for h in _hosts(staged)]
    except ManifestError as e:
        return ProjectDomains(name, DEPLOYED, f"its staging site is up, but the staged "
                              f"release's hosts cannot be read: {e}", tuple(production))
    return ProjectDomains(name, DEPLOYED, None, tuple(production + staging))


def collect(paths: BoxPaths) -> list[ProjectDomains]:
    """Every deployed or damaged project with the domains it serves, by name."""
    return [project_domains(paths, name) for name in project_dir_names(paths)]


def project_entry(index: list[ProjectDomains], project: str) -> ProjectDomains | None:
    return next((p for p in index if p.project == project), None)


_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?")


def _under_wildcard(name: str, wildcard: str) -> bool:
    """Whether *name* is one label below `*.<parent>` (both normalised)."""
    label, dot, parent = name.partition(".")
    return bool(dot) and _HOST_LABEL.fullmatch(label) is not None and parent == wildcard[2:]


def lookup(index: list[ProjectDomains], name: str) -> list[Match]:
    """Who serves *name*: every exact host equal to it, or failing those,
    every wildcard host it sits directly under. Empty when nobody does."""
    wanted = normalise(name)
    domains = [d for p in index for d in p.domains]
    exact = [Match(d, EXACT) for d in domains if normalise(d.name) == wanted]
    if exact:
        return exact
    return [Match(d, WILDCARD) for d in domains
            if d.wildcard and _under_wildcard(wanted, normalise(d.name))]


def wildcard_trusted(index: list[ProjectDomains], project: str | None = None) -> bool:
    """Whether a wildcard match can stand: every project's domains but
    *project*'s are known. A project whose manifest (or staged manifest)
    cannot be read is still served by Caddy from its site file, and one of
    its unknown exact hosts would beat the wildcard."""
    return all(p.problem is None for p in index if p.project != project)


def serves(index: list[ProjectDomains], project: str, name: str) -> bool:
    """Whether *project* serves *name*: an exact host of its, or one of its
    wildcard hosts when nothing can beat it (wildcard_trusted)."""
    matches = lookup(index, name)
    if not any(m.domain.project == project for m in matches):
        return False
    return matches[0].via == EXACT or wildcard_trusted(index, project)


def unreadable_projects(index: list[ProjectDomains]) -> list[str]:
    """Projects whose domains are not all known."""
    return [p.project for p in index if p.problem is not None]
