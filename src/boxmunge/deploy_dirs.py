# SPDX-License-Identifier: Apache-2.0
"""The directories the deploy user writes and root code paths may create.

Commands run in the deploy shell (and over MCP) write into these. Root's
timers and upgrade write there too. `prepare_deploy_dirs` (run by the
upgrade) creates what is missing, as deploy's; `unwritable_by_deploy`
(doctor) reports any that are out of deploy's reach.

state/container-updates is in the set though only root's container-update
writes there: project-delete, in the deploy shell, removes the project's
entry. 0.11's root timer made it root:root, so the upgrade also gives it
back to deploy (`reown_state_dirs`). Deliberately absent, because only root
writes there: state/jobs (the action API's records; bootstrap/jobs-dirs.sh).
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.fs_walk import deploy_ids, open_dir_path, running_as_root

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

# Under state/. health and deploy: per-project health and deploy records
# (written by the root health timer as well as deploy-run commands); scans:
# CVE scan results; kev: the CISA catalog cache; start-refused and
# project-alerts: alert throttles; secrets-locks: writer locks for secrets
# files; backup: backup evidence (deploy's backups and root's check-all);
# cve: strict's fix deadlines and the suppression notice record, which a
# deploy-shell scan writes as well as root's nightly; container-updates:
# root's container-update records, which project-delete removes.
STATE_DIRS = ("health", "deploy", "scans", "kev", "cve",
              "start-refused", "project-alerts", "secrets-locks", "backup",
              "container-updates")
# Under state/: ones a root timer of 0.11 made root:root, with root's files
# in them, which the upgrade gives to deploy (prepare_deploy_dirs only makes
# what is missing).
REOWNED_STATE_DIRS = ("container-updates",)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
# Under projects/<name>/: `security suppress` writes suppressions.yml here.
PROJECT_DIRS = ("security",)

def _project_dir_names(paths: BoxPaths) -> list[str]:
    try:
        with os.scandir(paths.projects) as it:
            return sorted(e.name for e in it if e.is_dir(follow_symlinks=False))
    except FileNotFoundError:
        return []


def _targets(paths: BoxPaths) -> list[tuple[Path, str]]:
    """(parent, name) of every directory in the set, whether or not it exists."""
    found = [(paths.state, name) for name in STATE_DIRS]
    for project in _project_dir_names(paths):
        found += [(paths.projects / project, name) for name in PROJECT_DIRS]
    return found


def deploy_dirs(paths: BoxPaths) -> list[Path]:
    """The directories of the set that exist (a link in place of one is not one)."""
    return [parent / name for parent, name in _targets(paths)
            if (parent / name).is_dir() and not (parent / name).is_symlink()]


def prepare_deploy_dirs(paths: BoxPaths) -> list[str]:
    """Create state/<dir>, as deploy's, for each STATE_DIRS entry that is
    missing, and give the REOWNED_STATE_DIRS to deploy (reown_state_dirs).
    As root only; never changes a parent (/opt/boxmunge stays root's; state/
    and projects/ are deploy's from install). Returns the problems to report."""
    if not running_as_root() or deploy_ids() is None:
        return []
    for name in STATE_DIRS:
        mkdir_p_deploy(paths.state / name)
    return reown_state_dirs(paths)


def reown_state_dirs(paths: BoxPaths) -> list[str]:
    """Give each REOWNED_STATE_DIRS directory, and the plain files in it, to
    deploy. As root only. Nothing is followed: the directory and each entry
    are opened without following a link, and owned through the descriptor;
    the files go first, while a root-owned directory still keeps deploy out.
    Returns the problems (an entry that is a link, a directory or a file
    with another hard link is left as is), for the caller to report."""
    ids = deploy_ids()
    if not running_as_root() or ids is None:
        return []
    problems: list[str] = []
    state_fd = open_dir_path(paths.state)
    try:
        for name in REOWNED_STATE_DIRS:
            problems += _reown_dir(state_fd, paths.state / name, ids)
    finally:
        os.close(state_fd)
    return problems


def _reown_dir(state_fd: int, path: Path, ids: tuple[int, int]) -> list[str]:
    try:
        fd = os.open(path.name, _DIR_FLAGS, dir_fd=state_fd)
    except FileNotFoundError:
        return []
    except OSError as e:
        return [f"{path} is a link or not a directory ({e.strerror}), so it was not "
                f"re-owned for deploy. Remove it as the supervisor (sudo rm {path}); "
                f"the next upgrade makes it again"]
    try:
        problems = [p for entry in sorted(os.listdir(fd))
                    if (p := _reown_entry(fd, path / entry, ids))]
        if os.fstat(fd).st_uid != ids[0]:
            os.fchown(fd, *ids)
        return problems
    finally:
        os.close(fd)


def _reown_entry(dir_fd: int, path: Path, ids: tuple[int, int]) -> str | None:
    """Give one entry to deploy, or say why it was left as is."""
    try:
        fd = os.open(path.name, _FILE_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        return f"{path} was not re-owned for deploy: it is a link or cannot be opened ({e.strerror})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return (f"{path} was not re-owned for deploy: it is a directory, a FIFO or "
                    f"socket, or a file with another hard link, not a plain file "
                    f"(mode {oct(st.st_mode)}, {st.st_nlink} links)")
        if st.st_uid != ids[0]:
            os.fchown(fd, *ids)
        return None
    finally:
        os.close(fd)


def fix_command(directory: Path) -> str:
    """The command that gives deploy back a directory root made."""
    return f"sudo chown -R deploy:deploy {directory}"


def unwritable_by_deploy(paths: BoxPaths) -> list[Path] | None:
    """The directories of the set deploy cannot create files in, or None
    when there is no deploy user to ask about. Judged from the owner, group
    and mode, so it is the same answer whoever asks (root can write anything)."""
    ids = deploy_ids()
    if ids is None:
        return None
    uid, gid = ids
    gids = set(os.getgrouplist("deploy", gid))
    blocked = []
    for directory in deploy_dirs(paths):
        st = os.lstat(directory)
        if st.st_uid == uid:
            need = stat.S_IWUSR | stat.S_IXUSR
        elif st.st_gid in gids:
            need = stat.S_IWGRP | stat.S_IXGRP
        else:
            need = stat.S_IWOTH | stat.S_IXOTH
        if st.st_mode & need != need:
            blocked.append(directory)
    return blocked
