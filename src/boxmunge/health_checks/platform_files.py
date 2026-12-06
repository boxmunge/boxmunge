# SPDX-License-Identifier: Apache-2.0
"""Health check: is the code root runs still root's alone?

Root runs the venv slots (env-a, env-b, through env-active) and the wrappers
in bin/: the health and auto-update timers, an operator's sudo, and deploy's
sudo rule, which reaches the upgrade shim. install.sh and the shim make them
root-owned and not group- or other-writable (both set umask 022), and the
shim writes deploy's sudo rule with its own env_reset, !setenv and
secure_path. This
check reports drift from that: a path under /opt/boxmunge itself, bin/ or a
slot (walked without following links) owned by another user or writable by
group or other; env-active not root's link to env-a or env-b; the sudo rule
missing, a link, not root's 0440, or without its Defaults line.

Warns, never errors: a new check has no pre-upgrade baseline, so an error
from it during probation would roll back the release that introduces it.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_nofollow import read_text_nofollow

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "platform-files"
SUDOERS_FILE = Path("/etc/sudoers.d/boxmunge-deploy")
# The line sudoers_rule (scripts/boxmunge-upgrade.d/system.sh) writes;
# tests/shim/test_upgrade_policy.sh checks the two agree.
SUDOERS_DEFAULTS = ('Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, '
                    'secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"')
_SHOWN = 5


def check_platform_files(paths: BoxPaths, *, sudoers: Path = SUDOERS_FILE,
                         owner: int = 0) -> HealthCheck:
    """*owner* is the uid everything must belong to: root, or a test's own."""
    link = paths.root / "env-active"
    slots = (paths.root / "env-a", paths.root / "env-b")
    try:
        link_st = os.lstat(link)
    except FileNotFoundError:
        if any(os.path.lexists(slot) for slot in slots):
            return HealthCheck(NAME, "skip", f"no {link} at the moment (an upgrade replaces it "
                                             "as it swaps slots); the next health run checks")
        return HealthCheck(NAME, "skip", f"no {link}, env-a or env-b: not an installed box")
    # First: as deploy it raises PermissionError (a skip) before any walk.
    sudoers_issues = _sudoers(sudoers, owner, paths)
    issues = _env_active(paths, link, link_st, owner)
    issues += _path_issues(paths.root, os.lstat(paths.root), owner)
    issues += _walk(paths.bin, owner, required=True)
    for slot in slots:
        issues += _walk(slot, owner)
    issues += sudoers_issues
    if not issues:
        return HealthCheck(NAME, "ok", "bin/, env-a, env-b and deploy's sudo rule are root's alone")
    more = f" (and {len(issues) - _SHOWN} more)" if len(issues) > _SHOWN else ""
    return HealthCheck(NAME, "warn", (
        "; ".join(issues[:_SHOWN]) + more + ". Root runs this code, so find out what changed it"
        " (nothing boxmunge runs does), then as the supervisor user put it back: `sudo chown"
        " -R root:root <path>` and `sudo chmod -R go-w <path>`"))


def _env_active(paths: BoxPaths, link: Path, st: os.stat_result, owner: int) -> list[str]:
    if not stat.S_ISLNK(st.st_mode):
        return [f"{link} is not a link"]
    issues = [] if st.st_uid == owner else [f"{link} is owned by uid {st.st_uid}"]
    target = os.readlink(link)
    if target not in (str(paths.root / "env-a"), str(paths.root / "env-b")):
        issues.append(f"{link} points at {target}, not env-a or env-b")
    return issues


def _path_issues(path: Path, st: os.stat_result, owner: int) -> list[str]:
    issues = [] if st.st_uid == owner else [f"{path} is owned by uid {st.st_uid}"]
    # A link's own mode is meaningless (0777 on Linux); only its owner counts.
    if not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022:
        issues.append(f"{path} is group- or other-writable "
                      f"(mode {stat.S_IMODE(st.st_mode):04o})")
    return issues


def _walk(top: Path, owner: int, *, required: bool = False) -> list[str]:
    """Every path under *top*, *top* included, never following a link. A
    missing *top* is an issue only if *required* (a slot not made yet is
    fine); a directory removed mid-walk (a slot being rebuilt) is skipped,
    and one it cannot read raises."""
    try:
        st = os.lstat(top)
    except FileNotFoundError:
        return [f"{top} is missing"] if required else []
    if not stat.S_ISDIR(st.st_mode):
        return [f"{top} is not a directory"]
    issues = _path_issues(top, st, owner)

    def unreadable(e: OSError) -> None:
        if not isinstance(e, FileNotFoundError):
            raise e
    for dirpath, dirnames, filenames in os.walk(top, onerror=unreadable, followlinks=False):
        for name in (*dirnames, *filenames):
            path = Path(dirpath, name)
            try:
                entry_st = os.lstat(path)
            except FileNotFoundError:
                continue  # removed mid-walk (a pip run): nothing left to check
            issues += _path_issues(path, entry_st, owner)
    return issues


def _sudoers(sudoers: Path, owner: int, paths: BoxPaths) -> list[str]:
    rewrite = f"`sudo {paths.bin}/boxmunge-upgrade install-sudoers` rewrites it"
    try:
        st = os.lstat(sudoers)
    except FileNotFoundError:
        return [f"{sudoers} is missing, so deploy cannot run upgrades; {rewrite}"]
    if not stat.S_ISREG(st.st_mode):
        return [f"{sudoers} is not a regular file; {rewrite}"]
    issues = [] if st.st_uid == owner else [f"{sudoers} is owned by uid {st.st_uid}"]
    if stat.S_IMODE(st.st_mode) != 0o440:
        issues.append(f"{sudoers} has mode {stat.S_IMODE(st.st_mode):04o}, not 0440 "
                      f"(`sudo chmod 0440 {sudoers}`)")
    if SUDOERS_DEFAULTS not in read_text_nofollow(sudoers).splitlines():
        issues.append(f"{sudoers} lacks its Defaults line (env_reset, !setenv, secure_path); {rewrite}")
    return issues
