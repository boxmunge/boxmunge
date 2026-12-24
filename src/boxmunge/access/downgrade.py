# SPDX-License-Identifier: Apache-2.0
"""Before an older release takes over: give it the files it reads.

`write_version1` runs before every rollback (staging-teardown-all) and before an
owner's force-target to a release without the access file. It can be stopped
anywhere and run again, and does nothing once it has finished.

- A version 1 consent file on disk is the truth, whether the migration did not
  finish or an earlier run of this did. It stays exactly as it is.
- Otherwise the marker says that the access file is the truth, and the version 1
  files and the owner's keys are written from what is in force in it now.

When that fails the older release finds no consent file, and so gives plugins no
access. The tombstones stay, so upgrading again cannot revive what was revoked.
"""
from __future__ import annotations

import os
import re

from boxmunge.access import keys_file, store, version1
from boxmunge.access.migration import RELEASE, earlier_copy
from boxmunge.access.view import AccessView
from boxmunge.crashpoint import crash_point
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_bytes_nofollow, unlink_nofollow
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.release_version import from_pep440, semver_precedence

ARCHIVE = f"{RELEASE}-downgraded"
LOCK_SECONDS = 10                              # a rollback does not wait longer for another change
_DIST_INFO = re.compile(r"boxmunge_server-(.+)\.dist-info")


# --- which release takes over -------------------------------------------------

def reads_version1(version: str) -> bool:
    """Whether *version* reads the version 1 files."""
    return semver_precedence(version.split("+", 1)[0])[0] < semver_precedence(RELEASE)[0]


def rollback_reads_version1(paths) -> bool:
    """Whether the release in the slot that is not live does. Yes when that cannot
    be told: project keys are then removed without need, and nothing is revived."""
    live = os.path.basename(os.path.realpath(paths.root / "env-active"))
    slots = {"env-a": "env-b", "env-b": "env-a"}
    if live not in slots:
        return True
    found = [match[1] for path in (paths.root / slots[live]).glob("lib/python*/site-packages/*.dist-info")
             if (match := _DIST_INFO.fullmatch(path.name))]
    try:
        return len(found) != 1 or reads_version1(from_pep440(found[0].split("+", 1)[0]))
    except ValueError:                         # not a version this pipeline makes
        return True


# --- the projection -----------------------------------------------------------

def owner_keys(view: AccessView) -> list:
    """The owner's credentials that are in force."""
    now = store.now()
    return [row for key, row in view.access.credentials.items()
            if row.principal == view.access.owner and view.credential_refusal(key, now) is None]


def _project_keys(view: AccessView) -> int:
    now = store.now()
    return sum(row.principal != view.access.owner and view.credential_refusal(key, now) is None
               for key, row in view.access.credentials.items())


def _projection(view: AccessView) -> tuple[bytes, bytes]:
    return version1.render_plugin_access(BoxConsent.in_force(view), RootFlags.in_force(view))


def refusal(paths, target: str) -> str:
    """Why the owner's downgrade to *target* cannot start, with the command that
    resolves it, or an empty string. Changes nothing."""
    if not reads_version1(target):
        return ""
    try:
        if _consent_file(paths) or not store.migrated(paths):
            return ""
        _projection(store.load_view(paths))
        return ""
    except (OSError, ValueError) as exc:
        command = "" if "sudo " in str(exc) else f" Check the access files with: {store.VERIFY_COMMAND}"
        return (f"{target} cannot be given this box's plugin access and owner keys: {exc}{command} "
                "No downgrade was started and no blocklist entry was made.")


# --- the write ----------------------------------------------------------------

def _consent_file(paths) -> bool:
    return os.path.lexists(paths.config / version1.CONSENT_FILE)


def write_version1(paths, *, force_target: str = "") -> list[str]:
    """Leave the box as a release before the access file expects it. Returns lines to print.

    A rollback leaves this release's login wrapper, which refuses an open connection of a
    project key. *force_target* is the release whose own wrapper is installed instead."""
    with store.consent_lock(paths, timeout=LOCK_SECONDS):
        lines = []
        if store.migrated(paths):
            if not _consent_file(paths):
                lines = _write(paths, store.load_view(paths), force_target)
            _put_aside(paths)
            crash_point("access-downgrade-put-aside")
            # Upgrading again makes the access files afresh, so AIDE's database is due again too.
            unlink_nofollow(paths.aide_rules_written, missing_ok=True)
            unlink_nofollow(paths.access_marker, missing_ok=True)
            crash_point("access-downgrade-unmarked")
        # Without the marker an access file is an unfinished migration's, which starts afresh.
        unlink_nofollow(paths.access_file, missing_ok=True)
        return lines


def _write(paths, view: AccessView, force_target: str) -> list[str]:
    keys, file = owner_keys(view), version1.authorized_keys()
    if file is not None:
        # First: the older release's sshd settings may still be this one's (a rollback leaves them).
        keys_file.render_for_older(paths, view)
        crash_point("access-downgrade-rendered")
        version1.write_keys(file, keys)
        crash_point("access-downgrade-keys")
    try:
        version1.write_plugin_access(paths, *_projection(view))
    except BaseException:
        store.drop_v1_files(paths)
        raise
    removed = _project_keys(view)
    lines = [f"Access: {len(keys)} owner key{'s' * (len(keys) != 1)} and the plugin access in force were written "
             "for the older release."]
    if removed:
        still_open = (f"gets the ordinary deploy shell of {force_target}, which has no project limits: every project, "
                      "every deploy command. Once this downgrade has finished, close" if force_target else
                      "can stay open until it is closed. To close")
        lines.append(f"WARNING: {removed} project key{'s were' if removed != 1 else ' was'} removed by the "
                     f"downgrade; re-issue them after upgrading again. A connection one of them has open now {still_open} "
                     "every connection of deploy: sudo loginctl terminate-user deploy")
    return lines


def _put_aside(paths) -> None:
    """Keep the access file as a record, and for what authorized_keys cannot say about a reinstated key."""
    try:
        data = read_bytes_nofollow(paths.access_file, limit=store.ACCESS_MAX_BYTES)
    except FileNotFoundError:
        return
    for file in (paths.state / "migrations" / ARCHIVE / paths.access_file.name, earlier_copy(paths)):
        atomic_write_bytes(file, data, mode=store.PRIVATE_MODE, owner=store.file_owner())


def main(args: list[str]) -> int:
    """`check` or `write`, for the upgrade shim's force-target."""
    from pathlib import Path
    from boxmunge.paths import BoxPaths
    from boxmunge.safe_text import line
    if len(args) != 3 or args[0] not in ("check", "write"):
        raise SystemExit("Use: python -m boxmunge.access.downgrade check|write BOX_ROOT VERSION")
    step, paths, target = args[0], BoxPaths(Path(args[1])), args[2]
    if step == "check":
        if why := refusal(paths, target):
            raise SystemExit(line(why))
        return 0
    if not reads_version1(target):
        return 0
    try:
        for text in write_version1(paths, force_target=target):
            print(text)
    except (OSError, ValueError) as exc:
        raise SystemExit(line(str(exc)))
    from boxmunge.api.job_downgrade import strip_identity_fields
    try:
        strip_identity_fields(paths)
    except OSError as exc:                     # the older release then lists fewer jobs, no more
        print(line(f"WARNING: finished job records were not rewritten for {target}: {exc}"))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
