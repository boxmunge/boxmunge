# SPDX-License-Identifier: Apache-2.0
"""Probation promotion — clear probation on user interaction.

A deploy, promote, rollback or restore during the probation window promotes
the upgrade at once, whoever runs it. The upgrade's stash holds each project's
manifest, compose file and deploy state as they were before the upgrade, so a
platform rollback after such a release would put the old files back under the
new one. It also keeps a problem the user caused from rolling the platform back.

A backup changes nothing a rollback would undo. The owner's ends probation,
because the operator is looking at the box; a project key's does not, because
that would accept the platform release for the whole box.

Only operator entry points may call this. A timer-driven backup (backup-all,
container-update's pre-update backup) must not: it would cut probation short
and open container-update's probation gate on a barely-tested platform. Nor
may a self-test, the one an operator runs included.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.access import caller
from boxmunge.log import log_operation, log_warning
from boxmunge.upgrade_state import UpgradeStateError, UpgradeStateUnreadable, clear_probation, read_probation

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def clear_probation_if_active(paths: BoxPaths, command: str) -> None:
    """If in probation, clear the probation marker so the upgrade is promoted.

    Note: the old venv is NOT removed here — this code runs as the deploy
    user which doesn't have permission to rmtree root-owned venv dirs.
    The next health-timer fire (root context) sees the orphan venv and
    cleans it up via boxmunge-upgrade check-probation.

    A marker this user cannot read is the one case that warns and carries
    on: the health timer still ends probation at expiry, and the warning says
    what a rollback before then would mean. Aborting the operator's deploy,
    backup or restore over it would only block the work (#107).
    """
    try:
        prob = read_probation(paths)
    except UpgradeStateUnreadable as e:
        log_warning(
            "upgrade",
            f"Cannot end the upgrade probation early: {e}. The {command} carries on; "
            "until the probation expires, a failing health check can still roll the "
            "platform back, and each project's files with it. To end it now, accepting the release, run as root: "
            f"sudo rm {paths.probation}",
            paths,
        )
        return
    if prob is None:
        return

    clear_probation(paths)
    log_operation(
        "upgrade",
        f"Probation ended early: user interaction ({command})",
        paths,
    )


def end_probation_for_backup(paths: BoxPaths) -> None:
    """What a requested backup does to probation, over SSH and MCP alike: the
    owner's ends it, a project key's leaves it and logs that it did."""
    if not caller.for_project_key():
        clear_probation_if_active(paths, "backup")
        return
    try:
        active = read_probation(paths) is not None
    except UpgradeStateError as e:
        caller.log_for_owner(paths, f"a project key's backup left the upgrade probation as it is; "
                             f"its record cannot be read: {e}")
        return
    if active:
        log_operation("upgrade", "Probation stays active: a project key's backup does not end it", paths)
