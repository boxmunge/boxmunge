# SPDX-License-Identifier: Apache-2.0
"""The host account every project's build worker runs as: boxmunge-build.

A system account and group of that name, made by bootstrap/build-worker-user.sh
on every install and upgrade: no login, no home, no subordinate ids, in no
other group. Its passwd entry reserves the uid, so no other account is given
it. On a box that does not remap, the worker and its build steps' root run as
this uid and gid on the host, which no login account shares (before 0.12.8 they
ran as uid 1000, often the cloud image's first login account). On a remapped
box the account only supplies the numbers: the worker runs as the remapped
range's start plus them.

The uid is a system one (below 1000), so on a box that does not remap a project
service may run as the same number (images often use 999); that is a number,
not an account, and gives neither access to the other's files outside Docker.
"""
from __future__ import annotations

import grp
import pwd
from pathlib import Path

from boxmunge.docker_run import DockerError

ACCOUNT = "boxmunge-build"
# A remapped container has ids 0-65535 and the worker's subordinate ids are the
# others but 0 and its own, so 1 would leave none below it; 65535 is nobody's.
_MIN_ID, _MAX_ID = 2, 65534
_LOGIN_REFUSED = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")
# Build steps' subordinate ids on a box that does not remap (project_builder).
STEP_IDS = range(100000, 165536)
_ETC = Path("/etc")
_FIX = "run install.sh from this release again (every upgrade runs it)"


def _subid_lines(name: str) -> list[tuple[str, int, int]]:
    """(owner, start, count) of each well-formed line of /etc/subuid or subgid."""
    try:
        text = (_ETC / name).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    lines = []
    for line in text.splitlines():
        owner, _, rest = line.partition(":")
        start, _, count = rest.partition(":")
        if start.isdigit() and count.isdigit():
            lines.append((owner, int(start), int(count)))
    return lines


def account_problem() -> str | None:
    """What is wrong with the build account, or None when it is usable."""
    try:
        user = pwd.getpwnam(ACCOUNT)
    except KeyError:
        return f"the build workers' account {ACCOUNT} does not exist; {_FIX} to make it"
    try:
        group = grp.getgrnam(ACCOUNT)
    except KeyError:
        return (f"the build workers' account {ACCOUNT} has no group of that name; make one "
                f"(groupadd --system {ACCOUNT}; usermod -g {ACCOUNT} {ACCOUNT})")
    uid, gid = user.pw_uid, user.pw_gid
    if group.gr_gid != gid:
        return (f"the build workers' account {ACCOUNT} has primary group {gid}, not its own group "
                f"{ACCOUNT} ({group.gr_gid}); fix it with usermod -g {ACCOUNT} {ACCOUNT}")
    if not (_MIN_ID <= uid <= _MAX_ID and _MIN_ID <= gid <= _MAX_ID):
        return (f"the build workers' account {ACCOUNT} has uid {uid} and gid {gid}; a build worker "
                f"needs both from {_MIN_ID} to {_MAX_ID}. Remove the account and its group "
                f"(userdel {ACCOUNT}; groupdel {ACCOUNT}) and {_FIX}")
    sharing = sorted(p.pw_name for p in pwd.getpwall() if p.pw_uid == uid and p.pw_name != ACCOUNT)
    if sharing:
        return (f"the build workers' account {ACCOUNT} shares uid {uid} with {', '.join(sharing)}; "
                f"remove {ACCOUNT} and its group (userdel {ACCOUNT}; groupdel {ACCOUNT}) and {_FIX}")
    sharing = sorted(g.gr_name for g in grp.getgrall() if g.gr_gid == gid and g.gr_name != ACCOUNT)
    if sharing:
        return (f"the build workers' group {ACCOUNT} shares gid {gid} with {', '.join(sharing)}; "
                f"remove {ACCOUNT} and its group (userdel {ACCOUNT}; groupdel {ACCOUNT}) and {_FIX}")
    member_of = sorted(g.gr_name for g in grp.getgrall() if ACCOUNT in g.gr_mem)
    if member_of:
        return (f"the build workers' account {ACCOUNT} is also in group(s) {', '.join(member_of)}; "
                f"take it out (gpasswd -d {ACCOUNT} <group>)")
    if user.pw_shell not in _LOGIN_REFUSED:
        return (f"the build workers' account {ACCOUNT} has login shell {user.pw_shell}; give it "
                f"none (usermod -s /usr/sbin/nologin {ACCOUNT})")
    for name, own in (("subuid", uid), ("subgid", gid)):
        if any(owner in (ACCOUNT, str(own)) for owner, _, _ in _subid_lines(name)):
            return (f"the build workers' account {ACCOUNT} has subordinate ids in /etc/{name}; "
                    f"remove its line there")
    return None


def step_ids_problem() -> str | None:
    """Another account whose subordinate ids overlap the build steps' own on a
    box that does not remap (STEP_IDS): that account could act on the files
    build steps make. None when there is none."""
    for name in ("subuid", "subgid"):
        overlapping = sorted({owner for owner, start, count in _subid_lines(name)
                              if start < STEP_IDS.stop and STEP_IDS.start < start + count})
        if overlapping:
            return (f"/etc/{name} gives {', '.join(overlapping)} ids in {STEP_IDS.start}-"
                    f"{STEP_IDS.stop - 1}, which build steps use on a box that does not remap")
    return None


def worker_ids() -> tuple[int, int]:
    """The build account's uid and gid. Raises DockerError, so the build fails
    naming the fix, when the account is missing or unusable."""
    problem = account_problem()
    if problem:
        raise DockerError(f"Cannot start a build worker: {problem}.")
    user = pwd.getpwnam(ACCOUNT)
    return user.pw_uid, user.pw_gid


if __name__ == "__main__":
    # bootstrap/build-worker-user.sh: the account it made or found must be usable.
    import sys
    if problem := account_problem():
        sys.exit(f"ERROR: {problem}.")
