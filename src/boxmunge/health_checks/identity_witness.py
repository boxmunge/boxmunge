# SPDX-License-Identifier: Apache-2.0
"""Identity health: can the service's two readers read their records on the host?

`identity/witness/` holds, per realm, `<realm_id>.gen`, `.head` and, while an operation is
in progress, `.intent`. admin writes them and front reads them. The service's health only
shows what admin can read: when front alone can't (a group or mode changed by hand), health
looks fine while front refuses the realm, and every realm when it can't search the
directory. So root looks for itself, by name as front does, and never at what a record holds.

Every start of the unit sets the directory's owner and mode again (host_setup.prepare_dirs),
but never a record's.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from boxmunge.fs_walk import open_dir_path
from boxmunge.health_checks.identity_findings import Findings, as_root
from boxmunge.identity import host_paths
from boxmunge.identity.host_setup import Mapped
from boxmunge.userns.offset import RemapError, recorded_offset

NOT_LOOKED = (OSError, RemapError)   # what `look` raises when it can't tell
INTENT = ".intent"
RECORDS = (".gen", ".head", INTENT)
READ, SEARCH = 0o4, 0o1
RESTART = as_root(f"systemctl restart {host_paths.UNIT}")


@dataclass(frozen=True)
class Problem:
    """Something in witness/ that isn't as the service needs it, and which reader it stops."""
    what: str
    fix: str
    front: bool = False   # sign-in is refused
    admin: bool = False   # the service's own reports about the realm rest on what it couldn't read
    records: tuple[str, ...] = ()


@dataclass(frozen=True)
class Look:
    directory: Problem | None = None                        # then no record was looked at
    realms: dict[str, list[Problem]] = field(default_factory=dict)

    def _stops_admin(self, realm: str) -> list[Problem]:
        every = [self.directory] if self.directory is not None else self.realms.get(realm, [])
        return [p for p in every if p.admin]

    def explains_state(self, realm: str) -> bool:
        """admin can't read a record, so it takes the realm for one put back from a snapshot."""
        return bool(self._stops_admin(realm))

    def explains_unreadable(self, realm: str) -> bool:
        """The service's `intent_unreadable` for the realm is one of these problems."""
        return any(p is self.directory or INTENT in p.records for p in self._stops_admin(realm))


def record_path(paths, realm_id: str, suffix: str = INTENT) -> Path:
    return host_paths.witness_dir(paths) / f"{realm_id}{suffix}"


def _blocked(st: os.stat_result, mapped: Mapped, bit: int) -> tuple[bool, bool]:
    """Whether front, and admin, lack `bit` on it. Both run with group 64100 alone and no
    capabilities, so the first class that matches decides."""
    def lacks(role: int) -> bool:
        shift = 6 if st.st_uid == mapped.uid(role) else 3 if st.st_gid == mapped.uid(host_paths.GROUP) else 0
        return not st.st_mode >> shift & bit
    return lacks(host_paths.FRONT), lacks(host_paths.ADMIN)


def _is(st: os.stat_result) -> str:
    return f"owner {st.st_uid}:{st.st_gid}, mode {stat.S_IMODE(st.st_mode):04o}"


def _directory(where: Path, st: os.stat_result | None, mapped: Mapped) -> Problem | None:
    if st is None or not stat.S_ISDIR(st.st_mode):
        found = "is missing" if st is None else "is not a directory (a link, say)"
        return Problem(f"The identity service's directory {where} {found}, so its next start fails.",
                       f"find out what changed it and put the directory back under that name, with what was in it, "
                       f"then {RESTART}. If its records are lost, every realm has to be restored")
    front, admin = _blocked(st, mapped, SEARCH)
    if not (front or admin):
        return None
    owner, group, mode = host_paths.SERVICE_DIRS["witness"]
    effect = ("so sign-ins, sessions and token grants of every realm are refused. Visitors may see a page that says "
              "the realm is being restored, though no restore runs") if front else \
        "so the identity service can't tell the state of any realm, and changes are refused"
    return Problem(f"The identity service can't look up its records in {where} ({_is(st)}), {effect}.",
                   f"{RESTART}, which gives the directory its owner {mapped.uid(owner)}:{mapped.uid(group)} and mode "
                   f"{mode:04o} again", front, admin)


def _wrong_modes(realm: str, wrong: list[tuple[Path, str, os.stat_result]], mapped: Mapped) -> Problem:
    readers = [_blocked(st, mapped, READ) for _, _, st in wrong]
    front, admin = any(f for f, _ in readers), any(a for _, a in readers)
    named = ", ".join(f"{path} ({_is(st)})" for path, _, st in wrong)
    effect = ("so sign-ins, sessions and token grants of this realm are refused, even where the service's own report "
              "calls it ready") if front else "so it can't tell the realm's state, and changes to it are refused"
    owner = f"{mapped.uid(host_paths.ADMIN)}:{mapped.uid(host_paths.GROUP)}"
    files = " ".join(str(path) for path, _, _ in wrong)
    return Problem(f"The identity service can't read its record of realm {realm}, {named}, {effect}.",
                   as_root(f"systemctl stop {host_paths.UNIT}; sudo chown {owner} {files}; sudo chmod "
                           f"{host_paths.WITNESS_FILE_MODE:04o} {files}; sudo systemctl start {host_paths.UNIT}")
                   + ". Sign-in pauses for every realm meanwhile", front, admin, tuple(s for _, s, _ in wrong))


def _not_a_file(realm: str, path: Path, suffix: str, st: os.stat_result) -> Problem:
    """admin only ever puts a plain file there. front refuses a link in place of `.gen` or `.head`;
    one in place of `.intent` it follows inside its container, so what it makes of it isn't known here."""
    link = stat.S_ISLNK(st.st_mode)
    refused = not (link and suffix == INTENT)
    effect = "so sign-ins of this realm are refused" if refused else \
        "so changes to the realm are refused, and its sign-ins may be"
    return Problem(f"The identity service's record of realm {realm}, {path}, is {'a link' if link else 'not a file'}, "
                   f"{effect}.",
                   f"find out what put it there, then {as_root(f'systemctl stop {host_paths.UNIT}')}, put the plain "
                   f"file back under that name (or, without it, only move the {'link' if link else 'other thing'} away) "
                   f"and start the unit again. If the realm then awaits finalise, "
                   f"{as_root(f'boxmunge-server identity restore {realm}')}",
                   front=refused, admin=refused and not link, records=(suffix,))


def _records(directory: Path, fd: int, realm: str, realm_id: str, mapped: Mapped) -> list[Problem]:
    found, wrong = [], []
    for suffix in RECORDS:
        path = directory / f"{realm_id}{suffix}"
        try:
            st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue   # an operation that ended just now, say; the service itself reports one it misses
        if not stat.S_ISREG(st.st_mode):
            found.append(_not_a_file(realm, path, suffix, st))
        elif any(_blocked(st, mapped, READ)):
            wrong.append((path, suffix, st))
    return ([_wrong_modes(realm, wrong, mapped)] if wrong else []) + found


def look(paths, live: dict) -> Look:
    """The directory, then each live realm's records. Raises one of NOT_LOOKED when it can't tell."""
    offset = recorded_offset(paths)
    if offset is None:
        raise RemapError(f"{paths.config_file} does not record the box's user-namespace offset")
    mapped, where = Mapped(offset), host_paths.witness_dir(paths)
    parent = open_dir_path(where.parent)
    try:
        try:
            st = os.stat(where.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        problem = _directory(where, st, mapped)
        if problem is not None:
            return Look(problem)
        fd = os.open(where.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        realms = {name: _records(where, fd, name, entry["id"], mapped) for name, entry in sorted(live.items())}
    finally:
        os.close(fd)
    return Look(None, {name: problems for name, problems in realms.items() if problems})


def findings(seen: Look, found: Findings) -> None:
    """Warnings, never errors: a new error in probation rolls the upgrade back. Both releases start
    the unit the same way, and neither start mends a record."""
    for problem in [seen.directory] if seen.directory is not None else [p for ps in seen.realms.values() for p in ps]:
        found.add("warn", problem.what, problem.fix)


def not_looked(error: Exception, found: Findings) -> None:
    found.add("warn", f"Could not check the owner and mode of the identity service's records: {error}.",
              "see to what it names; the next check tries again")
