# SPDX-License-Identifier: Apache-2.0
"""The host account every project's build worker runs as: boxmunge-build.

A system account and group of that name, made by bootstrap/build-worker-user.sh
on every install and upgrade: no login, no home, no subordinate ids. Its passwd
entry reserves the uid, so no other account is given it. On a box that does not
remap, the worker and its build steps' root run as this uid on the host, which no
login account shares (before 0.12.8 they ran as uid 1000, often the cloud image's
first login account). On a remapped box it is a container uid like any other.
"""
from __future__ import annotations

import grp
import pwd

from boxmunge.docker_run import DockerError

ACCOUNT = "boxmunge-build"
# A remapped container has ids 0-65535 only, and 65535 is nobody's on the host.
_MAX_UID = 65534
_FIX = "run install.sh from this release again (every upgrade runs it) to make it"


def account_problem() -> str | None:
    """What is wrong with the build account, or None when it is usable."""
    try:
        user = pwd.getpwnam(ACCOUNT)
    except KeyError:
        return f"the build workers' account {ACCOUNT} does not exist; {_FIX}"
    try:
        group = grp.getgrnam(ACCOUNT)
    except KeyError:
        return f"the build workers' account {ACCOUNT} has no group of that name; {_FIX}"
    if group.gr_gid != user.pw_gid:
        return (f"the build workers' account {ACCOUNT} has primary group {user.pw_gid}, not its "
                f"own group {ACCOUNT} ({group.gr_gid}); fix it with usermod -g {ACCOUNT} {ACCOUNT}")
    if not (0 < user.pw_uid <= _MAX_UID and 0 < user.pw_gid <= _MAX_UID):
        return (f"the build workers' account {ACCOUNT} has uid {user.pw_uid} and gid "
                f"{user.pw_gid}; a build worker needs both from 1 to {_MAX_UID}. Remove the "
                f"account and its group, then {_FIX}")
    return None


def worker_ids() -> tuple[int, int]:
    """The build account's uid and gid. Raises DockerError, so the build fails
    naming the fix, when the account is missing or unusable."""
    problem = account_problem()
    if problem:
        raise DockerError(f"Cannot start a build worker: {problem}.")
    user = pwd.getpwnam(ACCOUNT)
    return user.pw_uid, user.pw_gid
