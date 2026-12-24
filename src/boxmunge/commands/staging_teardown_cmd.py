# SPDX-License-Identifier: Apache-2.0
"""boxmunge-server staging-teardown-all --reason platform-rollback

Run by the upgrade shim with the release being rolled back from, before it
swaps back. Every rollback passes here, whichever release's shim runs it, so
0.14.0's shim fixes the name and the arguments. A rollback resumed after the
swap needs nothing more: this ran before that swap, and running it twice
changes nothing.

First it prepares the access files (access/downgrade.py), so that nothing slow
below can keep an older release from finding its own form of them, and then the
finished job records. Neither can stop the rollback.

Then the staged releases (D14): an older release does not know the slot. Every project's
staged release is torn down with the unstage core and the operator is told
to re-stage it. A slot an open promote needs is kept (unstage's own
guard). That, a failure, or a project whose lock is held is alerted with
that project's manual commands and never blocks the rollback, so this
always exits 0.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from boxmunge.commands.unstage_cmd import promote_needs_slot, teardown_staging_locked
from boxmunge.fileutil import LockError, project_lock
from boxmunge.fleet import report_project_failure
from boxmunge.log import log_error, log_operation
from boxmunge.notify import notify
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.project_inventory import project_dirs
from boxmunge.staged_release import has_slot, manual_teardown

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

REASONS = ("platform-rollback",)
DISCARDED_ALERT = "staged release discarded by the platform rollback; re-stage it"


def _tear_down(paths: BoxPaths, name: str, reason: str) -> str | None:
    """The unstage core under the project's lock, never waited for. None
    once torn down, otherwise why not."""
    try:
        with project_lock(name, paths):
            needed = promote_needs_slot(name, paths)
            if needed is not None:
                return needed
            if not teardown_staging_locked(name, paths, component=reason):
                return "the teardown failed (see the log)"
            return None
    except LockError as e:
        return str(e)


def _addressable(name: str, reason: str, paths: BoxPaths) -> bool:
    """False, after reporting it, for a directory whose name is not a valid
    project name: no path of it can be addressed."""
    try:
        validate_project_name(name, paths=paths)
    except InvalidProjectName as e:
        report_project_failure(reason, name, e, paths)
        return False
    return True


def _prepare_older_release(paths: BoxPaths, reason: str) -> None:
    """What a release before 0.14.1 needs. Each failure is said and passed over."""
    from boxmunge.access import downgrade
    from boxmunge.api.job_downgrade import strip_identity_fields

    def failed(title: str, body: str) -> None:
        print(f"ERROR: {body}", file=sys.stderr)
        log_error(reason, body, paths)
        notify(paths, title, body, component=reason, priority=1)

    try:
        if not downgrade.rollback_reads_version1(paths):
            return
        for text in downgrade.write_version1(paths):
            print(text)
            log_operation(reason, text, paths)
            if text.startswith("WARNING: "):
                notify(paths, "boxmunge rollback: project keys removed", text.removeprefix("WARNING: "),
                       component=reason, priority=1)
    except Exception as e:
        failed("boxmunge rollback: plugin access not carried back",
               f"The platform rollback did not write the plugin access and the owner's keys for the older release: "
               f"{str(e).rstrip('.')}. Unless config/plugin-access.yml is there, that release gives plugins no "
               "access. Check ~deploy/.ssh/authorized_keys: a key you revoked since the upgrade may still be in it, "
               "and one you added since may be missing. Then grant plugin access again with: "
               "sudo boxmunge-server plugin access add PLUGIN --project PROJECT --level LEVEL")
    try:
        strip_identity_fields(paths)
    except Exception as e:
        failed("boxmunge rollback: job records not rewritten",
               f"The platform rollback did not rewrite the finished job records, so the older release may not list "
               f"every job: {e}")


def run_staging_teardown_all(paths: BoxPaths, reason: str) -> int:
    _prepare_older_release(paths, reason)
    for project_dir in project_dirs(paths):
        name = project_dir.name
        if (not _addressable(name, reason, paths)
                or not has_slot(paths, name)):
            continue
        why = _tear_down(paths, name, reason)
        if why is None:
            log_operation(reason, "Staged release torn down", paths, project=name)
            notify(paths, f"{name}: staged release discarded", DISCARDED_ALERT,
                   component=reason, project=name, priority=1)
            continue
        print(f"ERROR: {name}: staged release not torn down: {why}", file=sys.stderr)
        log_error(reason, f"Staged release not torn down: {why}", paths, project=name)
        notify(paths, f"{name}: staged release not torn down",
               f"The platform rollback did not tear down {name}'s staged release: "
               f"{why.rstrip('.')}. The older release ignores it. To remove it: "
               f"{manual_teardown(paths, name)}",
               component=reason, project=name, priority=1)
    return 0


def cmd_staging_teardown_all(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, usage_error
    from boxmunge.paths import BoxPaths
    parsed = parse_args("staging-teardown-all", args, options={"--reason"})
    reason = parsed.get("--reason")
    if reason not in REASONS:
        usage_error("staging-teardown-all", "--reason platform-rollback is required")
    sys.exit(run_staging_teardown_all(BoxPaths(), reason))
