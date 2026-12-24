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
from boxmunge.access.schema import Project

ORIGIN = "registered on this box"


def live(paths, project: str) -> Project | None:
    """The enrolment a grant on *project* would use now, or None. An access file
    that cannot be read raises. Behind a fault in the tombstones one counts as live."""
    if not store.migrated(paths):
        return None
    view = store.load_view(paths)
    row = view.access.projects.get(project)
    return row if row and (view.ledger.fault or view.revocation(row.id) is None) else None


def enrol(paths, project: str) -> None:
    """Enrol *project* if it is not. No grant is written and no enrolment changed."""
    if live(paths, project) is None:
        store.change(paths, lambda work: plugin_grants.project_id(work, project, ORIGIN))


def end(paths, project: str) -> None:
    """End the enrolment with every grant on it, tombstones first."""
    if store.migrated(paths) or os.path.lexists(paths.access_file) or store.v1_files(paths):
        store.change(paths, lambda work: plugin_grants.end_project(work, project))
