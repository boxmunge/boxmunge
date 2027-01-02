# SPDX-License-Identifier: Apache-2.0
"""A plugin's grants in the access file, by project and plugin name.

A grant holds a consent tier, sensitive reads, or both. Changing one ends its
id and makes a new grant, so that a revoked id never describes more than it did
when it was revoked.
"""
from __future__ import annotations

import os
from typing import Iterator

from boxmunge import plugin_policy
from boxmunge.access import edit
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint
from boxmunge.access.schema import ALL_PROJECTS, READS, AccessFile, Flags, PluginGrant, PluginPrincipal, Project
from boxmunge.access.view import AccessView

READS_ORIGIN = "operator via plugin access"
_READ_NAMES = {operation: name for name, operation in READS.items()}


# --- reading ----------------------------------------------------------------

def _plugins(access: AccessFile) -> dict[str, str]:
    """{principal id: plugin name}"""
    return {key: row.plugin for key, row in access.principals.items() if isinstance(row, PluginPrincipal)}


def _names(access: AccessFile) -> dict[str, str]:
    return {row.id: name for name, row in access.projects.items()} | {ALL_PROJECTS: ALL_PROJECTS}


def in_force(view: AccessView, now=None) -> Iterator[tuple[str, str, PluginGrant]]:
    """(project name or "*", plugin name, grant) for every plugin grant in force."""
    from boxmunge.access.store import now as clock
    now, names = now or clock(), _names(view.access)
    if view.ledger.fault:
        raise AccessFileError(view.ledger.fault)
    for principal, plugin in _plugins(view.access).items():
        for grant in view.grants_for(principal, now):
            yield names[grant.project], plugin, grant


def security_plugins(view: AccessView) -> list[str]:
    return [plugin for principal, plugin in _plugins(view.access).items() if view.security_view(principal)]


def _principal_of(access: AccessFile, plugin: str) -> str | None:
    return next((key for key, name in _plugins(access).items() if name == plugin), None)


def find(access: AccessFile, project: str, plugin: str) -> PluginGrant | None:
    names, principal = _names(access), _principal_of(access, plugin)
    return next((grant for grant in access.grants
                 if grant.principal == principal and names[grant.project] == project), None)


# --- changing (inside a store.Change) -----------------------------------------

def project_id(work, project: str, origin: str) -> str:
    """The id of an enrolled project, enrolling it if it is not."""
    if project == ALL_PROJECTS:
        return ALL_PROJECTS
    row = work.access.projects.get(project)
    if row is None:
        row = Project(mint(IdKind.PROJECT), format_time(work.now), origin)
        work.access = edit.add_project(work.access, project, row)
    return row.id


def principal_id(work, plugin: str, nonce: str | None) -> str:
    """The id of the plugin's principal, made if there is none. One left by an
    earlier installation, with nothing granted to it, is replaced."""
    access = work.access
    held = _principal_of(access, plugin)
    if held and access.principals[held].install_nonce != nonce and held not in access.flags \
            and not any(grant.principal == held for grant in access.grants):
        work.revoke(edit.revoke_principal, held, reason="plugin installed again")
        held = None
    if held is None:
        held = mint(IdKind.PRINCIPAL)
        work.access = edit.add_principal(work.access, held, PluginPrincipal(plugin, plugin, nonce))
    return held


def install_nonce(paths, plugin: str) -> str | None:
    """The nonce of a plugin installed from source. A registry plugin has none."""
    from boxmunge.plugin_store import PluginStore
    if not os.path.lexists(paths.config / "plugins.yml"):
        return None
    grant = PluginStore(paths, owner=plugin_policy.OWNER).read().get(plugin)
    return (grant.release or {}).get("nonce") if grant else None


def _replace(work, paths, project, plugin, held, tier, reads, origin) -> None:
    if held is None and tier is None and not reads:
        return
    if held is not None:
        if (held.tier, set(held.reads), held.origin) == (tier, set(reads), origin):
            return
        ends = tier is None and not reads
        work.revoke(edit.revoke_grant, held.id, reason="plugin access removed" if ends else "plugin access changed")
        if ends:
            return
    if held is not None and tier in (None, held.tier) and set(reads) <= set(held.reads):
        # Taking something away adds nothing to the file, so it works when the file is full.
        principal, on = held.principal, held.project
    else:
        # Either may be new: they go into the file before the grant that names them.
        principal = principal_id(work, plugin, install_nonce(paths, plugin))
        on = project_id(work, project, "plugin access")
    work.access = edit.add_grant(work.access, PluginGrant(mint(IdKind.GRANT), principal, on, tier,
                                                          tuple(sorted(reads)), origin))


def set_tier(work, paths, project: str, plugin: str, tier: str | None, origin: str | None) -> None:
    """Give the plugin this consent tier on the project; None takes it away. Its reads
    stay, under the origin the grant had."""
    held = find(work.access, project, plugin)
    if held is None and tier is None:
        return
    reads = held.reads if held else ()
    _replace(work, paths, project, plugin, held, tier, reads, origin if tier else held.origin)


def set_read(work, paths, project: str, plugin: str, operation: str, on: bool) -> None:
    """Turn one sensitive read on or off. The consent tier stays."""
    held = find(work.access, project, plugin)
    reads = set(held.reads) if held else set()
    (reads.add if on else reads.discard)(_READ_NAMES[operation])
    _replace(work, paths, project, plugin, held, held.tier if held else None, reads,
             held.origin if held else READS_ORIGIN)


def add(work, paths, project: str, plugin: str, tier: str | None, operations, origin: str | None) -> None:
    """A first grant with this tier and these sensitive reads, for the migration."""
    if tier or operations:
        _replace(work, paths, project, plugin, None, tier, {_READ_NAMES[name] for name in operations},
                 origin or READS_ORIGIN)


def set_security(work, paths, plugin: str, on: bool) -> None:
    held = _principal_of(work.access, plugin)
    if on == bool(held and held in work.access.flags and work.access.flags[held].security_view):
        return
    held = principal_id(work, plugin, install_nonce(paths, plugin)) if on else held
    work.access = edit.set_flags(work.access, held, Flags(security_view=on))


def clear_reads(work, paths, plugin: str) -> None:
    set_security(work, paths, plugin, False)
    names = _names(work.access)
    for grant in [grant for grant in work.access.grants if grant.principal == _principal_of(work.access, plugin)]:
        _replace(work, paths, names[grant.project], plugin, grant, grant.tier, (), grant.origin)


def end_project(work, project: str, reason: str = "project removed") -> None:
    """End a project's enrolment with its grants; for "*", the grants that cover every project.

    An enrolment nothing refers to gave no access, so it goes without a tombstone.
    Registering and deleting projects then does not fill the tombstone file."""
    if project == ALL_PROJECTS:
        for grant in [grant for grant in work.access.grants
                      if isinstance(grant, PluginGrant) and grant.project == ALL_PROJECTS]:
            work.revoke(edit.revoke_grant, grant.id, reason=reason)
        return
    kept = next((row.raw["id"] for row in work.access.inert_in("projects") if row.key == project), None)
    row = work.access.projects.get(project)
    if row and not edit.names_project(work.access, row.id):
        work.access = edit.remove_project(work.access, row.id)
    elif row or kept:
        work.revoke(edit.revoke_project, row.id if row else kept, reason=reason)
