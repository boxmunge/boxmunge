# SPDX-License-Identifier: Apache-2.0
"""The offline steps of a realm restore (contract v2 §9.2): stop the identity
service, place a snapshot (and, on a rebuilt box, the journals), start it.

Every realm on the box pauses while the three containers are stopped. The
identity service's directories belong to its remapped uids, so names there
are worked on beneath directory descriptors (root_dir) and a placed file
takes the owner and group of the directory it lands in.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from boxmunge.identity import host_paths, idp_starting
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.admin_starts import AdminStarts
from boxmunge.identity.idp_starting import LOOK, START_UP_WAIT, StillStarting, once_started, service_starting
from boxmunge.identity.journal_copies import Parsed, parse
from boxmunge.identity.root_dir import RootDir, RootDirError
from boxmunge.state import StateError

READY_WAIT_SECONDS = START_UP_WAIT
SIDE_FILES = ("-wal", "-shm", "-journal")
INSTANCE_JOURNAL = "instance.jsonl"


class IdpRuntimeError(Exception):
    """A container step failed: the reason and the fix."""


class PlaceError(IdpRuntimeError):
    """Placing a snapshot failed; `intact` says whether the realm's old store is still whole."""

    def __init__(self, message: str, intact: bool):
        super().__init__(message)
        self.intact = intact


class Runtime(Protocol):
    def stop(self) -> None: ...
    def start(self) -> None: ...
    def revive(self) -> bool: ...
    def resume_unit(self) -> str | None: ...
    def has_journal(self, name: str) -> bool: ...
    def read_journal(self, name: str) -> Parsed: ...
    def place_snapshot(self, realm_id: str, plain_fd: int, before_replace: Callable[[], None]) -> None: ...
    def place_journal(self, name: str, plain_fd: int, *, replace: bool = False) -> None: ...


def _copy(src: int, dst: int) -> int:
    os.lseek(src, 0, os.SEEK_SET)
    total = 0
    while chunk := os.read(src, 1 << 20):
        view = memoryview(chunk)
        while view:
            view = view[os.write(dst, view):]
        total += len(chunk)
    return total


@dataclass
class HostRuntime:
    paths: object
    starts: AdminStarts = field(init=False)     # set by `start`

    def stop(self) -> None:
        """Front, then admin, then signer (identity.service): nothing is staged after
        admin's final journal flush, so the snapshot placed next is not undercut."""
        from boxmunge.identity.service import ServiceError, stop_containers
        try:
            stop_containers()
        except ServiceError as exc:
            raise IdpRuntimeError(str(exc)) from exc

    def start(self) -> None:
        """The host paths first, then signer, admin, front. A boot whose unit start was refused
        (a restore left the service stopped) never made /run/boxmunge-idp's directories, and
        the restore that finishes that one starts the containers itself."""
        from boxmunge.identity import service
        try:
            service._prepare_host(self.paths)
            self.starts = AdminStarts(service.Docker(), self.paths)
            service.start_idp_in_order(self.starts)
        except service.start_errors() as exc:
            raise IdpRuntimeError(str(exc)) from exc

    def revive(self) -> bool:
        """After `start`: start admin again if it ended by itself during its start-up work."""
        from boxmunge.identity import service
        try:
            return self.starts.again()
        except service.start_errors() as exc:
            raise IdpRuntimeError(str(exc)) from exc

    def resume_unit(self) -> str | None:
        """After a restore finished one that had left the service stopped: a boot meanwhile
        left boxmunge-idp.service failed (its start refused), so it is started again (queued;
        its start finds the containers running and changes nothing). None when it is active."""
        from boxmunge.identity import service
        if service.systemctl("is-active", "--quiet", host_paths.UNIT) == 0:
            return None
        if service.systemctl("start", "--no-block", host_paths.UNIT) != 0:
            raise IdpRuntimeError(f"The identity service runs again, but {host_paths.UNIT} could not be "
                                  f"started to show it. Run: sudo systemctl restart {host_paths.UNIT}")
        return f"Queued a start of {host_paths.UNIT}: a boot had left it failed while the service was stopped."

    def _stores(self) -> RootDir:
        return RootDir(host_paths.realm_stores_dir(self.paths), private=False)

    def _journals(self) -> RootDir:
        return RootDir(host_paths.journal_dir(self.paths), private=False)

    def has_journal(self, name: str) -> bool:
        return self._journals().has(name)

    def place_snapshot(self, realm_id: str, plain_fd: int, before_replace: Callable[[], None]) -> None:
        """data/realms/<realm_id>.sqlite becomes the snapshot; its -wal, -shm and -journal go (§9.2.2).
        Every step is on the disk before the next, so a power cut never leaves the snapshot beside
        the old store's side files. The whole snapshot is written under a temporary name first; a
        failure up to there, or in `before_replace` (which records that the service must not
        start), leaves the old store as it was (PlaceError intact=True). Then the side files go,
        and with -wal may go changes the old store still needed, so from there on it is
        intact=False. The rename into place comes last."""
        stores = self._stores()
        name = f"{realm_id}.sqlite"
        replacing = False
        try:
            for left in stores.names():     # what a power cut left of an earlier placement
                if left.startswith(f".{name}.") and left.endswith(".tmp"):
                    stores.remove_name(left)
            with stores.new_file(name, replace=True, mode=0o660, owner=stores.owner()) as fd:
                _copy(plain_fd, fd)
                os.fsync(fd)
                before_replace()
                replacing = True
                for side in SIDE_FILES:
                    stores.remove_name(f"{name}{side}", missing_ok=True)
        except (OSError, RootDirError, StateError) as exc:
            if replacing:
                raise PlaceError(f"the old store in {stores.path} could not be replaced by it: {exc}",
                                 intact=False) from exc
            raise PlaceError(f"the snapshot could not be written to {stores.path}: {exc}", intact=True) from exc

    def read_journal(self, name: str) -> Parsed:
        """The journal at journal/<name>; JournalCopyError if it isn't one. In the instance journal a
        last line without its newline was cut short by a power cut; the service drops it when it
        next starts (contract v2 §6.23), so it isn't read here either. A realm's journal has no
        such rule: the service settles it from its own record of what was interrupted."""
        from boxmunge.identity.backup_state import JOURNAL_LIMIT
        data = self._journals().read(name, JOURNAL_LIMIT)
        if name == INSTANCE_JOURNAL:
            data = data[:data.rfind(b"\n") + 1]
        return parse(data, f"journal/{name}")

    def place_journal(self, name: str, plain_fd: int, *, replace: bool = False) -> None:
        """A journal copy at journal/<name>: where none is (a rebuilt box, §9.2.3), or with
        `replace` over a rolled-back journal the copy extends (the restore checked that)."""
        journals = self._journals()
        with journals.new_file(name, replace=replace, mode=0o600, owner=journals.owner()) as fd:
            _copy(plain_fd, fd)


def wait_for_realm(idp: AdminClient, realm: str, revive: Callable[[], bool], *,
                   wait: float = READY_WAIT_SECONDS) -> dict:
    """realm.status once the containers just started answer, their start-up work is done and the
    realm itself could be read. `revive` is the runtime's."""
    until = idp_starting.clock() + wait
    try:
        once_started(idp, "health", {}, wait=wait, revive=revive,
                     starting=lambda _, result: service_starting(result))
        return once_started(idp, "realm.status", {"realm": realm}, wait=max(0.0, until - idp_starting.clock()),
                            revive=revive)
    except StillStarting as exc:
        doing = ("is still finishing its start-up work" if exc.op == "health"
                 else f"still can't read realm {realm}'s data")
        raise IdpRuntimeError(f"The snapshot is in place, but the identity service {doing} after {wait:g} s, so the "
                              f"restore of realm {realm} waits to be finished (it has not failed). {LOOK} Once "
                              f"health no longer says it is starting, run the same restore again to finish it."
                              ) from exc
    except IdentityRefusal as exc:
        if exc.op not in ("connect", "exchange") and exc.code != "internal":
            raise
        raise IdpRuntimeError(f"The identity service gave no usable answer after it was started "
                              f"({exc.message}). Check boxmunge health; the realm stays paused until "
                              f"the restore is finalised.") from exc
