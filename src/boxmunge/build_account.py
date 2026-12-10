# SPDX-License-Identifier: Apache-2.0
"""The host account every project's build worker runs as: boxmunge-build.

A system account and group of that name, made by bootstrap/build-worker-user.sh
on every install and upgrade: no login, no home, in no other group. Its passwd
entry reserves the uid, so no other account is given it. On a box that does not
remap, the worker and its build steps' root run as this uid and gid on the
host, which no login account shares (before 0.12.8 they ran as uid 1000, often
the cloud image's first login account). On a remapped box the account only
supplies the numbers: the worker runs as the remapped range's start plus them.

Its one block of subordinate ids, 65536 from a 65536-aligned start above
1,000,000 that no other account's range or id overlaps, is reserved for it in
/etc/subuid and /etc/subgid by the same script: on a box that does not remap,
build steps' ids other than root are that block (before 0.12.8, 100000-165535,
which cloud images usually give the first login account, who could then act on
build-step processes). On a remapped box steps use container ids instead and
the block is only held.

The uid is a system one (below 1000), so on a box that does not remap a project
service may run as the same number (images often use 999); that is a number,
not an account, and gives neither access to the other's files outside Docker.
"""
from __future__ import annotations

import grp
import pwd
import sys
from pathlib import Path
from typing import NamedTuple

from boxmunge.docker_run import DockerError
from boxmunge.userns.offset import RemapError, SubRange, read_subids

ACCOUNT = "boxmunge-build"
# A remapped container has ids 0-65535 and the worker's subordinate ids are the
# others but 0 and its own, so 1 would leave none below it; 65535 is nobody's.
_MIN_ID, _MAX_ID = 2, 65534
_LOGIN_REFUSED = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")
STEP_COUNT = 65536
_STEP_FLOOR = -(-1_000_000 // STEP_COUNT) * STEP_COUNT
_MAX_SUBID = 2**32 - 1
_ETC = Path("/etc")
_FIX = "run install.sh from this release again (every upgrade runs it)"


class BuildIds(NamedTuple):
    uid: int
    gid: int
    steps: int  # the start of the account's block of STEP_COUNT subordinate ids


def _ranges() -> tuple[list[SubRange], list[SubRange]]:
    return read_subids(_ETC / "subuid"), read_subids(_ETC / "subgid")


def _own(ranges: list[SubRange], uid: int) -> list[SubRange]:
    """The lines naming the account: both files name a user, by name or uid."""
    return [r for r in ranges if r.owner in (ACCOUNT, str(uid))]


def _step_block(uid: int) -> tuple[int | None, str | None]:
    """The account's step block, or the problem with it."""
    try:
        subuid, subgid = _ranges()
    except RemapError as e:
        return None, str(e)
    u, g = _own(subuid, uid), _own(subgid, uid)
    if not u and not g:
        return None, (f"the build workers' account {ACCOUNT} has no build-step ids reserved in "
                      f"/etc/subuid and /etc/subgid; {_FIX} to reserve them")
    if not (len(u) == len(g) == 1 and u[0].start == g[0].start
            and u[0].count == g[0].count == STEP_COUNT and u[0].start >= _STEP_FLOOR
            and u[0].start % STEP_COUNT == 0 and u[0].start + STEP_COUNT - 1 <= _MAX_SUBID):
        return None, (f"the build workers' account {ACCOUNT} has subordinate ids other than one "
                      f"aligned block of {STEP_COUNT} above 1,000,000 at the same start in both files "
                      f"({u} / {g}); fix /etc/subuid and /etc/subgid by hand, then {_FIX}")
    return u[0].start, None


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
    return _step_block(uid)[1]


def _host_ids() -> set[int]:
    return {p.pw_uid for p in pwd.getpwall()} | {g.gr_gid for g in grp.getgrall()}


def step_ids_problem(steps: int) -> str | None:
    """Another account whose subordinate ids, uid or gid fall in the build
    steps' block: on a box that does not remap, that account could act on the
    processes and files build steps make. None when there is none."""
    uid = pwd.getpwnam(ACCOUNT).pw_uid
    try:
        subuid, subgid = _ranges()
    except RemapError as e:
        return str(e)
    for name, ranges in (("subuid", subuid), ("subgid", subgid)):
        others = sorted({r.owner for r in ranges
                         if r.owner not in (ACCOUNT, str(uid)) and r.overlaps(steps, STEP_COUNT)})
        if others:
            return (f"/etc/{name} gives {', '.join(others)} ids in {steps}-{steps + STEP_COUNT - 1}, "
                    f"the build steps' own on a box that does not remap; give "
                    f"{'it' if len(others) == 1 else 'them'} another range")
    inside = sorted(i for i in _host_ids() if steps <= i < steps + STEP_COUNT)
    if inside:
        return (f"host id(s) {', '.join(map(str, inside))} fall in {steps}-{steps + STEP_COUNT - 1}, "
                f"the build steps' own on a box that does not remap; move them out of that range")
    return None


def free_step_block() -> int:
    """The first 65536-aligned block of STEP_COUNT ids above 1,000,000 that no
    line of /etc/subuid or /etc/subgid and no host uid or gid overlaps."""
    subuid, subgid = _ranges()
    taken, ids = subuid + subgid, _host_ids()
    start = _STEP_FLOOR
    while start + STEP_COUNT - 1 <= _MAX_SUBID:
        if not any(r.overlaps(start, STEP_COUNT) for r in taken) \
                and not any(start <= i < start + STEP_COUNT for i in ids):
            return start
        start += STEP_COUNT
    raise RemapError(f"no free block of {STEP_COUNT} ids above 1,000,000 in subuid and subgid")


def worker_ids() -> BuildIds:
    """The build account's uid, gid and step block. Raises DockerError, so the
    build fails naming the fix, when the account is missing or unusable."""
    problem = account_problem()
    if problem:
        raise DockerError(f"Cannot start a build worker: {problem}.")
    user = pwd.getpwnam(ACCOUNT)
    steps, problem = _step_block(user.pw_uid)
    if steps is None:
        raise DockerError(f"Cannot start a build worker: {problem}.")
    return BuildIds(user.pw_uid, user.pw_gid, steps)


def block_to_reserve() -> int | None:
    """Where to reserve the account's step block, or None when /etc/subuid or
    /etc/subgid already names it (account_problem then judges what it holds)."""
    uid = pwd.getpwnam(ACCOUNT).pw_uid
    subuid, subgid = _ranges()
    if _own(subuid, uid) or _own(subgid, uid):
        return None
    return free_step_block()


def _main(argv: list[str]) -> int:
    """bootstrap/build-worker-user.sh: `--block-to-reserve` prints the start of
    the block to reserve for the account (nothing when it holds one); no
    argument checks the account is usable."""
    if argv == ["--block-to-reserve"]:
        try:
            start = block_to_reserve()
        except RemapError as e:
            print(f"ERROR: {e}.", file=sys.stderr)
            return 1
        if start is not None:
            print(start)
        return 0
    if argv:
        print("usage: python -m boxmunge.build_account [--block-to-reserve]", file=sys.stderr)
        return 2
    if problem := account_problem():
        print(f"ERROR: {problem}.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
