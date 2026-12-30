# SPDX-License-Identifier: Apache-2.0
"""Identity health: realms the service set aside at start-up, or can't read or export well.

The service sets a realm aside (state `start_up_failed`) once its own process has ended
twice during that realm's start-up steps, so the other realms can go on. Everything here
is a warning, never an error: a new error in probation rolls the upgrade back, which
repairs none of it.
"""
from __future__ import annotations

from boxmunge import safe_text
from boxmunge.health_checks import identity_intent
from boxmunge.health_checks.identity_findings import Findings, as_root
from boxmunge.identity import host_paths

START_UP_FAILED = "start_up_failed"                 # the realm state
SET_ASIDE = "realm_start_up_failed"                 # the warning, on a realm or on the instance
NOT_READ_IN_TIME = "store_not_read_in_time"         # a realm's warning: nothing for the owner to do
UNREADABLE = "store_unreadable"
RUN_DIR_REFUSED = "admin_run_dir_refused"
RETRY = as_root("boxmunge-server identity retry-start-up")
MEMORY = ("a process that was killed counts too, so if the box ran out of memory (exit code 137 in "
          f"{as_root(f'docker inspect {host_paths.CONTAINERS[1]}')}), free some first")


def _said(message: str) -> str:
    return f" It says: {safe_text.line(message)}"


def set_aside_text(name: str) -> str:
    return (f"Realm {name} is set aside: the identity service stopped twice while it was starting this "
            f"realm. Its data is kept, visitors see a maintenance page, and the other realms go on.")


def set_aside_fix(restore: str) -> str:
    return f"{RETRY} tries it again ({MEMORY}); if it is set aside again, restore the realm: {restore}"


def set_aside_findings(row: dict, restore: str, found: Findings) -> None:
    """A live realm in `start_up_failed`; its warning's message says at which step.
    An operation that is still open there waits with the realm."""
    name = row["realm"]
    said = "".join(_said(w["message"]) for w in row["warnings"] if w["code"] == SET_ASIDE)
    found.add("warn", f"{set_aside_text(name)}{said}{identity_intent.said(row)}", set_aside_fix(restore))


def gone_realm_findings(warning: dict, found: Findings) -> None:
    """The same for a realm that is retired, or not one of the service's any more."""
    found.add("warn", f"The identity service could not finish its start-up work for a realm that is no longer "
                      f"live (id {safe_text.line(str(warning.get('realm_id')))}).{_said(warning['message'])}",
              f"{RETRY} tries it again ({MEMORY})")


def run_dir_findings(warning: dict, owner: str | None, found: Findings) -> None:
    """`owner`: admin's uid:gid on this host, None when the box's offset isn't known. A start sets both too."""
    directory = host_paths.RUN_ROOT / "admin"
    restart = as_root(f"systemctl restart {host_paths.UNIT}")
    uid, _, gid = (owner or "").partition(":")
    make = f"{as_root(f'install -d -o {uid} -g {gid} -m 0700 {directory}')}, then " if owner else ""
    found.add("warn", f"The identity service can't use its run directory {directory}, so a realm that keeps "
                      f"stopping it at start-up is not set aside.{_said(warning['message'])}",
              f"{make}{restart}, which sets the directory's owner and mode")


def store_findings(name: str, warning: dict, restore: str, found: Findings) -> bool:
    """The warnings about a realm's store file. False when `warning` isn't one of them."""
    code, said = warning["code"], _said(warning["message"])
    if code == "store_near_export_limit":
        found.add("warn", f"Realm {name}'s data is close to 4 GiB, the most a snapshot can hold; past it the realm "
                          f"gets no new snapshots and image switches stop.{said}",
                  "its sign-in history is kept for good and doesn't shrink, so plan a backup of the whole identity "
                  "data volume for this realm")
    elif code == "store_export_slow":
        found.add("warn", f"Realm {name}'s last snapshot took long; past 100 s it fails.{said}",
                  "check what else uses the disk that holds the identity data, or move it to a faster one")
    elif code == UNREADABLE:
        found.add("warn", f"The identity service can't read realm {name}'s data file, so changes to the realm are "
                          f"refused and it gets no new snapshot.{said}",
                  f"check the disk that holds the identity data ({as_root('dmesg')} shows disk errors) and the "
                  f"file's owner and mode; if the data is damaged, {restore}")
    else:
        return False
    return True
