# SPDX-License-Identifier: Apache-2.0
"""Hosts the platform serves itself, which no project may serve.

The UI gate's passkey sign-in host (auth_host in config/ui.json), every
registered plugin's UI host (config/plugins.yml), in any phase, and every
identity realm's auth host (config/identity-auth-hosts.json, derived from
root's realms.json so deploy can read it). Caddy routes them
to the gate or the identity service; a project serving one could take passkey sign-in or a
plugin's dashboard to its own app. Plugin install already refuses a host a
project serves (plugin_backend.preflight); this is the other direction:
deploy, stage, promote and rollback refuse a release that names one, and
health and the upgrade check report a project that already does.

Names compare as the domain index compares them (normalise). A wildcard
project host is no claim here: every reserved host keeps an exact Caddy site,
a failed or removing plugin's a static 503 (ui_caddy.generate), and Caddy
serves an exact site before a wildcard.
Any of these files existing but unreadable is an error, never "nothing reserved".
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from boxmunge.domain_index import normalise
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class ReservedHostsUnreadable(ValueError):
    """ui.json or plugins.yml exists but cannot be read."""


@dataclass(frozen=True)
class Holder:
    what: str     # "this box's passkey sign-in host (auth_host in ui.json)"
    serves: str   # what a project could take over by serving it
    remedy: str   # how to free the host instead


def held(paths: BoxPaths) -> dict[str, Holder]:
    """normalised host -> who holds it. Raises ReservedHostsUnreadable."""
    holders: dict[str, Holder] = {}
    if os.path.lexists(paths.config / "ui.json"):
        from boxmunge import ui_config
        try:
            auth = ui_config.read(paths)["auth_host"]
        except StateError as e:
            raise ReservedHostsUnreadable(
                f"{str(e).rstrip('.')}. Project hosts cannot be checked against the UI "
                f"sign-in host until it can be read") from e
        holders[normalise(auth)] = Holder(
            "this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in",
            "move sign-in to another host first with sudo boxmunge-server ui auth-host set OTHER_HOST")
    if os.path.lexists(paths.config / "plugins.yml"):
        from boxmunge import plugin_store
        try:
            grants = plugin_store.installed(paths)  # every phase, read from plugins.yml
        except StateError as e:
            raise ReservedHostsUnreadable(
                f"{str(e).rstrip('.')}. Project hosts cannot be checked against plugin UI "
                f"hosts until they can be read") from e
        for name, grant in sorted(grants.items()):
            holders.setdefault(normalise(grant.host), Holder(
                f"plugin {name}'s UI host (plugins.yml)", f"the {name} plugin's UI",
                f"give the plugin another host first (plugin install with its current version, "
                f"publisher and --host OTHER_HOST), or remove it with sudo boxmunge-server "
                f"plugin remove {name}"))
    from boxmunge.identity import auth_host_list
    try:   # deploy-readable; missing: no realm has an auth host
        auth_hosts = auth_host_list.read(paths)
    except StateError as e:
        raise ReservedHostsUnreadable(
            f"{str(e).rstrip('.')}. Project hosts cannot be checked against identity "
            f"auth hosts until it can be read") from e
    for host, realm in sorted(auth_hosts.items()):
        holders.setdefault(normalise(host), Holder(
            f"the sign-in host of identity realm {realm} ({auth_host_list.NAME})",
            f"sign-in for realm {realm}",
            f"move the realm's projects to another auth host first (an identity migration), "
            f"or retire the realm with sudo boxmunge-server identity retire {realm}"))
    return holders


def claims(paths: BoxPaths, hosts: list[str]) -> list[tuple[str, Holder]]:
    """Each of `hosts` the platform holds, with its holder, in order.
    Raises ReservedHostsUnreadable."""
    holders = held(paths)
    return [(host, holders[normalise(host)]) for host in hosts if normalise(host) in holders]


def describe(project: str, host: str, holder: Holder) -> str:
    return (f"{project} cannot serve {host}: it is {holder.what}, which Caddy routes to the "
            f"platform's own service, so a project serving it could take over {holder.serves}. Remove {host} "
            f"from the manifest's hosts and proxied_hosts, or {holder.remedy}")


def refusal(paths: BoxPaths, project: str, hosts: list[str]) -> str | None:
    """Why a release naming `hosts` must not be served, or None. A file
    that cannot be read refuses too."""
    try:
        found = claims(paths, hosts)
    except ReservedHostsUnreadable as e:
        return f"{e}. Inspect it over SSH, then retry"
    return "; ".join(describe(project, host, holder) for host, holder in found) or None


def release_hosts(manifest: dict, *, staging: bool = False) -> list[str]:
    """The names a release serves: its hosts and proxied_hosts, and while
    staging also their staging. names (the production ones follow on
    promote). Entries that are not names are left to manifest validation."""
    from boxmunge.domain_index import STAGING_PREFIX
    names = [h for field in ("hosts", "proxied_hosts")
             for h in (manifest.get(field) or []) if isinstance(h, str) and h]
    return names + ([STAGING_PREFIX + h for h in names] if staging else [])


def existing_claims(paths: BoxPaths, index=None) -> list[tuple[str, str, Holder]]:
    """(project, host, holder) for each host a deployed project serves now
    (production, and staging while its staging site is up) that the
    platform holds, from `index` (domain_index.collect) or a fresh one.
    Raises ReservedHostsUnreadable."""
    from boxmunge.domain_index import collect
    holders = held(paths)
    if not holders:
        return []
    return [(entry.project, domain.name, holders[normalise(domain.name)])
            for entry in (collect(paths) if index is None else index) for domain in entry.domains
            if normalise(domain.name) in holders]
