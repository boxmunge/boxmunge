# SPDX-License-Identifier: Apache-2.0
"""A project's enrolment in the access file, made at registration and ended at deletion.

Grants name the enrolment and not the project's name, so ending it ends them
all, and a later project of the same name starts without any. Anyone may ask
`live`. Root enrols and ends, for `boxmunge-consent-snapshot`, whose caller
gives nothing but a name; that caller checks the name and the registry first.
"""
from __future__ import annotations

import os

from boxmunge.access import plugin_grants, store
from boxmunge.access.ids import AccessFileError
from boxmunge.access.schema import ACCESS_MAX_BYTES, AccessFile, Project, render_access

ORIGIN = "registered on this box"
FULL_PERCENT = 80                              # the rest of the access file is kept for keys and grants


def _count(n: int, what: str) -> str:
    return f"{n} {what}{'s' * (n != 1)}"


def live(paths, project: str) -> Project | None:
    """The enrolment a grant on *project* would use now, or None. An access file
    that cannot be read raises. Behind a fault in the tombstones one counts as live."""
    if not store.migrated(paths):
        return None
    view = store.load_view(paths)
    row = view.access.projects.get(project)
    return row if row and (view.ledger.fault or view.revocation(row.id) is None) else None


def room(access: AccessFile) -> int:
    """How many bytes new projects may still add; negative when they are over their share."""
    return ACCESS_MAX_BYTES * FULL_PERCENT // 100 - len(render_access(access))


def enrol(paths, project: str) -> None:
    """Enrol *project* if it is not. No grant is written and no enrolment changed.
    Refused when the access file would be over FULL_PERCENT of its limit."""
    def add(work):
        plugin_grants.project_id(work, project, ORIGIN)
        if room(work.access) < 0:
            held = ", ".join((_count(len(work.access.projects) - 1, "project"),
                              f"{_count(len(work.access.credentials), 'key')} and {_count(len(work.access.grants), 'grant')}"))
            raise AccessFileError(
                f"{project} was not enrolled: {paths.access_file} would be over {FULL_PERCENT}% of its limit of "
                f"{ACCESS_MAX_BYTES // 1024} KiB, and the rest is kept for keys and grants. Projects, keys or grants "
                f"may be what fills it: it holds {held}. Remove what is no longer needed; for a project, with: "
                "project-delete PROJECT")
    if live(paths, project) is None:
        store.change(paths, add)


def end(paths, project: str) -> None:
    """End the enrolment with every grant on it, tombstones first."""
    if store.migrated(paths) or os.path.lexists(paths.access_file) or store.v1_files(paths):
        store.change(paths, lambda work: plugin_grants.end_project(work, project))
