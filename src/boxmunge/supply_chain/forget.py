# SPDX-License-Identifier: Apache-2.0
"""A deleted or forgotten project's supply-chain state goes with it.

project-delete and project-forget (commands.project_delete_cmd.
remove_project_state) remove the project's ledger, its decisions and the
record of a container update in progress, so a project made again under
the name starts with no approvals, pins, trusted publishers or interrupted
update of the old one's.

The caller holds the project lock. The decisions go under their
decision-write lock, the ledger and the in-progress record under the
ledger lock (the lock container-update writes that record under): the
lock order every supply-chain writer keeps. A project with none of the
three takes no lock, so none is made for it. The lock files themselves
stay, as the project lock file does: another writer may have one open,
and an unlinked name would give the next opener a second lock on a fresh
inode. Every writer of the three holds the project lock, as the caller
does, so none can appear between the look and the removal.
"""
from __future__ import annotations

import os
from typing import TYPE_CHECKING

from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.supply_chain.locks import write_lock

if TYPE_CHECKING:
    from pathlib import Path

    from boxmunge.paths import BoxPaths


def supply_chain_files(paths: BoxPaths, project: str) -> tuple[Path, ...]:
    """The project's decisions, ledger and in-progress update record."""
    return (paths.supply_chain_decisions(project), paths.supply_chain_ledger(project),
            paths.supply_chain_inflight(project))


def forget_supply_chain(paths: BoxPaths, project: str) -> None:
    """Remove the project's ledger, decisions and in-progress update record.
    Caller holds the project lock. Raises OSError for a removal that fails."""
    if not any(os.path.lexists(f) for f in supply_chain_files(paths, project)):
        return
    with write_lock(paths.supply_chain_govern(project)):
        unlink_nofollow(paths.supply_chain_decisions(project), missing_ok=True)
        with write_lock(paths.supply_chain_ledger_lock(project)):
            unlink_nofollow(paths.supply_chain_ledger(project), missing_ok=True)
            unlink_nofollow(paths.supply_chain_inflight(project), missing_ok=True)
