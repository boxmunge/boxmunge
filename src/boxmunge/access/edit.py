# SPDX-License-Identifier: Apache-2.0
"""Changes to the access file. Every caller that changes it does so here.

Pure functions: each takes an AccessFile and returns a new one, checked by
rendering it, so a caller never holds a file that cannot be written.

- `add_*` puts one row in.
- `revoke_*` ends access. It returns the new file and the tombstones to append,
  in order. The caller appends and syncs those first, then writes the file. When
  the append is refused, the old file stays. After a stop between the two, the
  same call finishes the job: what already has a tombstone gets no second one.
- `remove_*` takes a row out and revokes nothing. It is for a row that was never
  used, and never for the owner's.

Taking a row out takes out what cannot be kept without it: a principal's
credentials, grants, flags and pairings, and a project's grants, workloads and
pairings. A row that is kept but not in force goes the same way, by its id.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from types import MappingProxyType
from typing import Any, Iterator, Mapping

from boxmunge.access.ids import ACCESS_FILE, AccessFileError
from boxmunge.access.schema import (
    AccessFile, Credential, Flags, Grant, InertRow, PluginPrincipal, Principal, Project, plain,
    render_access,
)
from boxmunge.access.tombstones import Ledger, Tombstone, next_tombstone
from boxmunge.access.view import AccessView

_KEYED = ("projects", "principals", "credentials", "flags")
_LISTED = ("grants", "pairings")


@dataclass(frozen=True)
class _Entry:
    """One row of any section, in force or not."""
    section: str
    id: str                      # a flag's is its principal's
    row: Mapping[str, Any]       # as written

    @property
    def belongs_to(self) -> set[str]:
        """The principals and projects this row cannot be kept without."""
        ends = [self.row, *(self.row.get(name) for name in ("consumer", "provider"))]
        return {end[name] for end in ends if isinstance(end, Mapping) for name in ("principal", "project")
                if isinstance(end.get(name), str)}


def _entry(section: str, key: str, row: Mapping[str, Any]) -> _Entry:
    return _Entry(section, key if section in ("principals", "credentials", "flags") else row["id"], row)


def _inert_entry(row: InertRow) -> _Entry:
    return _entry(row.section, row.key, row.raw)


def _entries(access: AccessFile) -> Iterator[_Entry]:
    for section in _KEYED:
        for key, row in getattr(access, section).items():
            yield _entry(section, key, plain(row))
    for section in _LISTED:
        for row in getattr(access, section):
            yield _entry(section, row.id, plain(row))
    yield from map(_inert_entry, access.inert)


def _find(access: AccessFile, section: str, id: str) -> _Entry:
    found = next((entry for entry in _entries(access) if entry.section == section and entry.id == id), None)
    if found is None:
        raise AccessFileError(f"{id} is not in the {section} of {ACCESS_FILE}.")
    return found


def _checked(access: AccessFile) -> AccessFile:
    render_access(access)
    return access


def _without(access: AccessFile, id: str) -> tuple[AccessFile, list[_Entry]]:
    """(the file without *id* and what belongs to it, the rows that went)"""
    entries, gone = list(_entries(access)), {id}
    while more := {entry.id for entry in entries if entry.belongs_to & gone} - gone:
        gone |= more
    left: dict[str, Any] = {
        section: MappingProxyType({key: row for key, row in getattr(access, section).items()
                                   if (row.id if section == "projects" else key) not in gone})
        for section in _KEYED}
    left |= {section: tuple(row for row in getattr(access, section) if row.id not in gone) for section in _LISTED}
    left["inert"] = tuple(row for row in access.inert if _inert_entry(row).id not in gone)
    return replace(access, **left), [entry for entry in entries if entry.id in gone]


# --- adding -----------------------------------------------------------------

def _added(access: AccessFile, section: str, new: Mapping[str, Any]) -> AccessFile:
    rows = getattr(access, section)
    for key in new:
        if key in rows or any(kept.key == key for kept in access.inert_in(section)):
            raise AccessFileError(f"{key} is already in the {section} of {ACCESS_FILE}.")
    return _checked(replace(access, **{section: MappingProxyType({**rows, **new})}))


def add_project(access: AccessFile, name: str, project: Project) -> AccessFile:
    return _added(access, "projects", {name: project})


def add_projects(access: AccessFile, projects: Mapping[str, Project]) -> AccessFile:
    """Many at once, checked once: checking a large file for each would take minutes."""
    return _added(access, "projects", projects)


def add_principal(access: AccessFile, principal_id: str, principal: Principal) -> AccessFile:
    if isinstance(principal, PluginPrincipal) and any(
            row.raw.get("plugin") == principal.plugin for row in access.inert_in("principals")):
        raise AccessFileError(f"Plugin {principal.plugin} already has a principal, kept but not in force.")
    return _added(access, "principals", {principal_id: principal})


def add_credential(access: AccessFile, ledger: Ledger, credential_id: str, credential: Credential) -> AccessFile:
    """With the key's row. A key that was revoked needs `reinstates`, its newest tombstone's hash."""
    if ledger.fault:
        raise AccessFileError(f"No key was added. {ledger.fault}")
    view = AccessView(access, ledger)
    if holder := view.credential_for_key(credential.fingerprint):
        raise AccessFileError(f"This key is already in {ACCESS_FILE}, as {holder}.")
    newest = view.newest_for_key(credential.fingerprint, credential.public_key)
    if newest and credential.reinstates is None:
        raise AccessFileError(f"This key was revoked at {newest.revoked_at}: {newest.reason}. "
                              "Adding it again must say that it is reinstated.")
    if credential.reinstates != (newest and newest.hash):
        raise AccessFileError("reinstates must name the newest revocation of this key.")
    return _added(access, "credentials", {credential_id: credential})


def add_grant(access: AccessFile, grant: Grant) -> AccessFile:
    if any((row.raw["principal"], row.raw.get("project")) == (grant.principal, grant.project)
           for row in access.inert_in("grants")):
        raise AccessFileError(f"{grant.principal} already has a grant on {grant.project}, kept but not in force.")
    return _checked(replace(access, grants=(*access.grants, grant)))


def set_flags(access: AccessFile, principal_id: str, flags: Flags) -> AccessFile:
    """Give a plugin principal these flags, in place of any it has. With none set, no row is kept."""
    if any(row.key == principal_id for row in access.inert_in("flags")):
        raise AccessFileError(f"The flags of {principal_id} are kept but not in force, and cannot be changed here.")
    rows = {**access.flags, principal_id: flags}
    if not flags.security_view:
        del rows[principal_id]
    return _checked(replace(access, flags=MappingProxyType(rows)))


# --- removing ---------------------------------------------------------------

def credentials_of(access: AccessFile, principal_id: str) -> tuple[str, ...]:
    """The ids of every key this principal has in the file, in force or not."""
    return tuple(entry.id for entry in _entries(access)
                 if entry.section == "credentials" and entry.row["principal"] == principal_id)


def names_project(access: AccessFile, project_id: str) -> bool:
    """Whether any row but the project's own holds its id, in force or not, in
    whatever field: a row a later release wrote may name it in one unknown here."""
    return render_access(access).count(project_id.encode()) > 1


def remove_project(access: AccessFile, project_id: str) -> AccessFile:
    return _removed(access, "projects", project_id)


def remove_principal(access: AccessFile, principal_id: str) -> AccessFile:
    _not_the_owner(access, principal_id)
    return _removed(access, "principals", principal_id)


def remove_credential(access: AccessFile, credential_id: str) -> AccessFile:
    if _find(access, "credentials", credential_id).row["principal"] == access.owner:
        raise AccessFileError(f"{credential_id} is an owner key: it is revoked, never only removed.")
    return _removed(access, "credentials", credential_id)


def remove_grant(access: AccessFile, grant_id: str) -> AccessFile:
    return _removed(access, "grants", grant_id)


def _removed(access: AccessFile, section: str, id: str) -> AccessFile:
    _find(access, section, id)
    return _checked(_without(access, id)[0])


def _not_the_owner(access: AccessFile, principal_id: str) -> None:
    if principal_id == access.owner:
        raise AccessFileError("The owner cannot be removed. Revoke one of the owner's keys instead.")


# --- revoking ---------------------------------------------------------------

Revoked = tuple[AccessFile, tuple[Tombstone, ...]]
_KINDS = {"projects": "project", "principals": "principal", "credentials": "credential", "grants": "grant"}


def revoke_project(access: AccessFile, ledger: Ledger, project_id: str, *, by: str, reason: str,
                   now: datetime) -> Revoked:
    """End a project's enrolment, with a tombstone for it and for each grant on it."""
    return _revoked(access, ledger, "projects", project_id, ("credentials", "grants"), by, reason, now)


def revoke_principal(access: AccessFile, ledger: Ledger, principal_id: str, *, by: str, reason: str,
                     now: datetime) -> Revoked:
    """End a principal, with a tombstone for it and for each of its keys."""
    _not_the_owner(access, principal_id)
    return _revoked(access, ledger, "principals", principal_id, ("credentials",), by, reason, now)


def revoke_grant(access: AccessFile, ledger: Ledger, grant_id: str, *, by: str, reason: str,
                 now: datetime) -> Revoked:
    return _revoked(access, ledger, "grants", grant_id, (), by, reason, now)


def revoke_credential(access: AccessFile, ledger: Ledger, credential_id: str, *, by: str, reason: str,
                      now: datetime, supervisor_allows_no_owner_key: bool = False) -> Revoked:
    """End one key. *supervisor_allows_no_owner_key* is for the supervisor route
    alone, which still works when the owner has no key left."""
    if _find(access, "credentials", credential_id).row["principal"] == access.owner \
            and not supervisor_allows_no_owner_key:
        view = AccessView(access, ledger)
        usable = [id for id in credentials_of(access, access.owner) if view.credential_refusal(id, now) is None]
        if usable == [credential_id]:
            raise AccessFileError(f"{credential_id} is the last owner key that works. Add another one first.")
    return _revoked(access, ledger, "credentials", credential_id, (), by, reason, now)


def _revoked(access, ledger, section, id, along, by, reason, now) -> Revoked:
    """Revoke *id*, and the rows of the sections in *along* that go with it."""
    if ledger.fault:
        raise AccessFileError(f"Nothing was revoked. {ledger.fault}")
    first = _find(access, section, id)
    left, gone = _without(access, id)
    known, new = {entry.id for entry in ledger.entries}, []
    for entry in (first, *(entry for entry in gone if entry.section in along)):
        if entry.id in known:
            continue
        known.add(entry.id)                    # two rows kept but not in force may share an id
        key = {name: entry.row[name] for name in ("fingerprint", "public_key")} \
            if entry.section == "credentials" else {}
        new.append(next_tombstone(ledger, kind=_KINDS[entry.section], id=entry.id, by=by, reason=reason,
                                  revoked_at=now, **key))
        ledger = replace(ledger, entries=(*ledger.entries, new[-1]))
    return _checked(replace(left, head=ledger.head)), tuple(new)
