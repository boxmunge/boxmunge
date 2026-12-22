# SPDX-License-Identifier: Apache-2.0
"""install.sh's root-only lock step: `python -P -m boxmunge.root_lock_heal <root>`.

upgrade-root/upgrade.lock is made root's, 0600, before anything else can
make it: the upgrade shim, upgrade_state.upgrade_lock and
lock_file.open_root_lock all refuse a lock that is not root's.

0.13 pre-releases took upgrade.lock (and userns-soak.lock) from supervisor
commands through the shared-lock path, which hands a lock file to deploy
(deploy:deploy 0660). After that, every upgrade, userns-commit and
docker-patch refused it. A lock found that way is given back to root in
place, only while nobody holds it (a holder keeps a lock on the inode, so
re-owning under it changes nothing it relies on, but a held lock means a
command is mid-run: the operator re-runs the install once it ends). It is
reached without following a link and must be a plain file with one link.
Each one given back is a line in the operational log. A lock owned by any
other user is refused, naming the fix: nothing boxmunge runs makes one.
"""
from __future__ import annotations

import errno
import fcntl
import os
import stat
import sys
from pathlib import Path

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import deploy_ids
from boxmunge.lock_file import give_back_to_root, open_root_lock_dir
from boxmunge.paths import BoxPaths

# (name, made when missing). userns-soak.lock is made by its own taker.
ROOT_LOCKS = (("upgrade.lock", True), ("userns-soak.lock", False))
MODE = 0o600


class RootLockHealError(Exception):
    """A root-only lock that cannot be made root's here; the message says why."""


def heal(paths: BoxPaths, deploy: tuple[int, int] | None) -> list[str]:
    """Make each root-only lock root's 0600; return a line per lock given back."""
    dir_fd = open_root_lock_dir(paths.upgrade_root)
    try:
        return [line for name, make in ROOT_LOCKS
                if (line := _settle(paths.upgrade_root / name, make, dir_fd, deploy))]
    finally:
        os.close(dir_fd)


def _settle(path: Path, make: bool, dir_fd: int, deploy: tuple[int, int] | None) -> str | None:
    flags = os.O_RDWR | (os.O_CREAT if make else 0)
    try:
        fd = open_regular_nofollow(Path(path.name), flags, MODE, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as e:
        if e.errno == errno.EAGAIN:  # the name kept being replaced as it was opened: not tampering
            raise RootLockHealError(f"{e} Run the install again.") from e
        # a link, FIFO, directory or extra hard link at the name
        raise RootLockHealError(f"{e} As the supervisor: sudo rm {path}, then run the "
                                "install again") from e
    try:
        st = os.fstat(fd)
        me = (os.geteuid(), os.getegid())
        if st.st_uid == me[0]:
            # Root's already; a held one (the upgrade shim holds upgrade.lock
            # while it runs install.sh) keeps its holder. Only the mode and
            # group are put back.
            if (st.st_gid, stat.S_IMODE(st.st_mode)) != (me[1], MODE):
                os.fchown(fd, -1, me[1])
                os.fchmod(fd, MODE)
            return None
        if deploy is None or st.st_uid != deploy[0]:
            raise RootLockHealError(
                f"{path} is owned by uid {st.st_uid}, neither root nor deploy; refusing to use "
                f"it as root. Find out who made it, then give it back to root as the "
                f"supervisor and run the install again: {give_back_to_root(path)}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RootLockHealError(
                f"{path} is deploy's and a running command holds it, so it is not given back "
                f"to root now. Run the install again once that command ends (find it as the "
                f"supervisor: sudo lslocks | grep {path.name})") from None
        os.fchown(fd, *me)
        os.fchmod(fd, MODE)
        return (f"{path} was deploy's (uid {st.st_uid}, gid {st.st_gid}, mode "
                f"{stat.S_IMODE(st.st_mode):04o}); gave it back to root, mode 0600")
    finally:
        os.close(fd)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("Usage: python -m boxmunge.root_lock_heal <boxmunge_root>", file=sys.stderr)
        return 64
    paths = BoxPaths(Path(argv[0]))
    try:
        healed = heal(paths, deploy_ids())
    except (RootLockHealError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if healed:
        from boxmunge.log import log_operation
        for line in healed:
            print(line)
            log_operation("install", line, paths, detail={"step": "root_lock_heal"})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
