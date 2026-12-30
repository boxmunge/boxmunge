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

GEN, INTENT = ".gen", ".intent"
RECORDS = (GEN, ".head", INTENT)
READ, WRITE, SEARCH = 0o4, 0o2, 0o1
RESTART = as_root(f"systemctl restart {host_paths.UNIT}")
CHECKED_AGAIN = "The service then checks the data again: don't restore anything because of its reports before that"
MEND_FIRST = ("first put right the realm's record that another finding here names, because the service then checks the "
              "data again. Only if it still reports this after that, ")
LINKS = 40     # how many links in a row Linux follows


@dataclass(frozen=True)
class Problem:
    """Something in witness/ that isn't as the service needs it, and what it stops."""
    what: str
    fix: str
    front: bool = False     # sign-in is refused
    admin: bool = False     # the service's own reports about the realm rest on what it couldn't read
    changes: bool = False   # sign-in goes on, and changes are refused
    records: tuple[str, ...] = ()
    unsure: bool = False    # `admin` is only likely: it can't be told here what admin gets


@dataclass(frozen=True)
class Look:
    directory: Problem | None = None
    realms: dict[str, list[Problem]] = field(default_factory=dict)
    failed: str | None = None                               # why the host could not be looked at
    mapped: Mapped | None = field(default=None, compare=False)

    def of(self, realm: str) -> list[Problem]:
        return [*([self.directory] if self.directory is not None else []), *self.realms.get(realm, [])]

    def _stops_admin(self, realm: str, record: str) -> bool:
        return any(p.admin and not p.unsure and (p is self.directory or record in p.records) for p in self.of(realm))

    def explains_state(self, realm: str) -> bool:
        """admin can't read a record, so it takes the realm for one put back from a snapshot."""
        return any(p.admin for p in self.of(realm))

    def explains_unreadable(self, realm: str) -> bool:
        """The service's `intent_unreadable` for the realm is one of these problems."""
        return self._stops_admin(realm, INTENT)

    def explains_altered(self, realm: str) -> bool:
        """admin can't read the realm's `.gen`, so it takes the store's own -wal for another store's
        and reports `store_schema_tampered`, which says nothing about the store."""
        return self._stops_admin(realm, GEN)

    def before_restoring(self, reading_fails: bool = False) -> str:
        """What comes before a restore in a fix, while it isn't known that admin can read the records:
        the host could not be looked at, or the service gets an error from one (`reading_fails`)."""
        if self.failed is None and not reading_fails:
            return ""
        why = "one gives it an error" if self.failed is None else f"their owner and mode could not be checked: {self.failed}"
        return (f"first make sure that the identity service can read its records ({why}), because it gives this same "
                f"report when it can't, and a restore loses data. If it can, ")

    def ids(self, owner: int, group: int) -> str | None:
        """`uid:gid` on the host for two of the containers' ids."""
        return None if self.mapped is None else f"{self.mapped.uid(owner)}:{self.mapped.uid(group)}"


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
    if st is None:
        return Problem(f"The identity service's directory {where} is missing. The service's next start makes it again, "
                       f"but empty, and no realm is then served until it has been restored.",
                       f"don't restart the service or the box yet. Put the directory back under that name, with what "
                       f"was in it, and only then {RESTART}. If its records are lost, every realm has to be restored")
    if not stat.S_ISDIR(st.st_mode):
        return Problem(f"The identity service's {where} is not a directory (a link, say), so the service's next start "
                       f"fails.",
                       f"find out what changed it and put the directory back under that name, with what was in it, "
                       f"then {RESTART}. If its records are lost, every realm has to be restored")
    owner, group, mode = host_paths.SERVICE_DIRS["witness"]
    mends = (f"{RESTART}, which gives the directory its owner {mapped.uid(owner)}:{mapped.uid(group)} and mode "
             f"{mode:04o} again")
    front, admin = _blocked(st, mapped, SEARCH)
    if not (front or admin):
        if not (_blocked(st, mapped, WRITE)[1] or _blocked(st, mapped, READ)[1]):
            return None
        return Problem(f"The identity service can't write its records in {where} ({_is(st)}). Sign-in goes on, but "
                       f"changes in every realm fail: deploys, invites, and removing someone's access too.",
                       mends, changes=True)
    effect = ("so sign-ins, sessions and token grants of every realm are refused. Visitors may see a page that says "
              "the realm is being restored, though no restore runs") if front else \
        "so the identity service can't tell the state of any realm, and changes are refused"
    return Problem(f"The identity service can't look up its records in {where} ({_is(st)}), {effect}.",
                   f"{mends}{f'. {CHECKED_AGAIN}' if admin else ''}", front, admin)


def mend(owner: str, records: list[Path]) -> str:
    files = " ".join(map(str, records))
    return (as_root(f"systemctl stop {host_paths.UNIT}; sudo chown {owner} {files}; sudo chmod "
                    f"{host_paths.WITNESS_FILE_MODE:04o} {files}; sudo systemctl start {host_paths.UNIT}")
            + ". Sign-in pauses for every realm meanwhile")


def _wrong_modes(realm: str, wrong: list[tuple[Path, str, os.stat_result]], mapped: Mapped) -> Problem:
    readers = [_blocked(st, mapped, READ) for _, _, st in wrong]
    front, admin = any(f for f, _ in readers), any(a for _, a in readers)
    named = ", ".join(f"{path} ({_is(st)})" for path, _, st in wrong)
    effect = ("so sign-ins, sessions and token grants of this realm are refused, even where the service's own report "
              "calls it ready") if front else "so it can't tell the realm's state, and changes to it are refused"
    return Problem(f"The identity service can't read its record of realm {realm}, {named}, {effect}.",
                   mend(f"{mapped.uid(host_paths.ADMIN)}:{mapped.uid(host_paths.GROUP)}", [p for p, _, _ in wrong])
                   + (f". {CHECKED_AGAIN}" if admin else ""), front, admin, records=tuple(s for _, s, _ in wrong))


def _followed(fd: int, path: Path, mapped: Mapped) -> bool | None:
    """Whether admin, which follows links, can read what this one leads to in the end, through names
    beside it. None: a target with a directory in it is looked up inside admin's container, so it
    can't be told here."""
    name = path.name
    for _ in range(LINKS):
        name = os.readlink(name, dir_fd=fd)
        if "/" in name:
            return None
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISLNK(st.st_mode):
            return stat.S_ISREG(st.st_mode) and not _blocked(st, mapped, READ)[1]
    return False


def _not_a_file(realm: str, path: Path, suffix: str, link: bool, followed: bool | None) -> Problem:
    """`followed`: whether admin can read it all the same, None when that isn't known. admin only ever puts a plain file there. front refuses a link in place of `.gen` or `.head`;
    one in place of `.intent` it follows inside its container, so what it makes of it isn't known here."""
    refused = not (link and suffix == INTENT)
    effect = "so sign-ins of this realm are refused" if refused else \
        "so changes to the realm are refused, and its sign-ins may be"
    admin = refused and not followed
    return Problem(f"The identity service's record of realm {realm}, {path}, is {'a link' if link else 'not a file'}, "
                   f"{effect}.",
                   f"find out what put it there, then {as_root(f'systemctl stop {host_paths.UNIT}')}, put the plain "
                   f"file back under that name (or, without it, only move the {'link' if link else 'other thing'} away) "
                   f"and start the unit again. "
                   f"{f'{CHECKED_AGAIN}. ' if admin else ''}If the realm awaits finalise once the unit runs, "
                   f"{as_root(f'boxmunge-server identity restore {realm}')}",
                   front=refused, admin=admin, changes=not refused, records=(suffix,), unsure=followed is None)


def _records(directory: Path, fd: int, realm: str, realm_id: str, mapped: Mapped, front_shut: bool) -> list[Problem]:
    """`front_shut`: front can't get into the directory at all, which is reported for every realm, so
    only what admin can't read is left to say."""
    found, wrong = [], []
    for suffix in RECORDS:
        path = directory / f"{realm_id}{suffix}"
        try:
            st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue   # an operation that ended just now, say; the service itself reports one it misses
        if not stat.S_ISREG(st.st_mode):
            link = stat.S_ISLNK(st.st_mode)
            problem = _not_a_file(realm, path, suffix, link, link and _followed(fd, path, mapped))
            if problem.admin or not front_shut:
                found.append(problem)
            continue
        front, admin = _blocked(st, mapped, READ)
        if admin or (front and not front_shut):
            wrong.append((path, suffix, st))
    return ([_wrong_modes(realm, wrong, mapped)] if wrong else []) + found


def look(paths, live: dict) -> Look:
    """The directory, then each live realm's records. Never raises for what it can't look at: `failed` says why."""
    mapped = None
    try:
        offset = recorded_offset(paths)
        if offset is None:
            raise RemapError(f"{paths.config_file} does not record the box's user-namespace offset")
        mapped = Mapped(offset)
        return _look(host_paths.witness_dir(paths), live, mapped)
    except (OSError, RemapError) as e:
        return Look(failed=str(e), mapped=mapped)


def _look(where: Path, live: dict, mapped: Mapped) -> Look:
    parent = open_dir_path(where.parent)
    try:
        try:
            st = os.stat(where.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        problem = _directory(where, st, mapped)
        if problem is not None and (st is None or not stat.S_ISDIR(st.st_mode) or problem.admin):
            return Look(problem, mapped=mapped)    # no record in it can be judged, or admin reaches none
        fd = os.open(where.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        front_shut = problem is not None and problem.front
        realms = {name: _records(where, fd, name, entry["id"], mapped, front_shut)
                  for name, entry in sorted(live.items())}
    finally:
        os.close(fd)
    return Look(problem, {name: problems for name, problems in realms.items() if problems}, mapped=mapped)


def findings(seen: Look, found: Findings) -> None:
    """Warnings, never errors: a new error in probation rolls the upgrade back. Both releases start
    the unit the same way, and neither start mends a record."""
    if seen.failed is not None:
        found.add("warn", f"Could not check the owner and mode of the identity service's records: {seen.failed}.",
                  "see to what it names; the next check tries again")
    for problem in [*([seen.directory] if seen.directory is not None else []), *(p for ps in seen.realms.values() for p in ps)]:
        found.add("warn", problem.what, problem.fix)
