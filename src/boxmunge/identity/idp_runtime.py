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
import subprocess
import time
from dataclasses import dataclass
from typing import Protocol

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.root_dir import RootDir, RootDirError

STOP_TIMEOUT = 90
READY_WAIT_SECONDS = 60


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
    def has_journal(self, name: str) -> bool: ...
    def journal_head(self, name: str) -> tuple[int, str]: ...
    def place_snapshot(self, realm_id: str, plain_fd: int) -> None: ...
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

    def _docker(self, *args: str) -> None:
        from boxmunge.docker_run import docker_env
        try:
            subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=STOP_TIMEOUT,
                           env=docker_env())
        except subprocess.TimeoutExpired as exc:
            raise IdpRuntimeError(f"docker {' '.join(args)} did not finish in {STOP_TIMEOUT} s. Check the identity "
                                f"service with boxmunge health.") from exc
        except subprocess.CalledProcessError as exc:
            raise IdpRuntimeError(f"docker {' '.join(args)} failed: {(exc.stderr or '').strip()}. Check the "
                                f"identity service with boxmunge health.") from exc

    def stop(self) -> None:
        for name in reversed(host_paths.CONTAINERS):
            self._docker("stop", name)

    def start(self) -> None:
        for name in host_paths.CONTAINERS:
            self._docker("start", name)

    def _stores(self) -> RootDir:
        return RootDir(host_paths.realm_stores_dir(self.paths), private=False)

    def _journals(self) -> RootDir:
        return RootDir(host_paths.journal_dir(self.paths), private=False)

    def has_journal(self, name: str) -> bool:
        return self._journals().has(name)

    def place_snapshot(self, realm_id: str, plain_fd: int) -> None:
        """data/realms/<realm_id>.sqlite becomes the snapshot; its -wal and -shm go (§9.2.2).
        The snapshot is renamed into place first: until then the old store and its
        side files are untouched (PlaceError intact=True); after it, the side files
        belong to no store and are removed (a failure there is intact=False)."""
        stores = self._stores()
        try:
            with stores.new_file(f"{realm_id}.sqlite", replace=True, mode=0o660, owner=stores.owner()) as fd:
                _copy(plain_fd, fd)
        except (OSError, RootDirError) as exc:
            raise PlaceError(f"the snapshot could not be written to {stores.path}: {exc}", intact=True) from exc
        try:
            for side in ("-wal", "-shm"):
                stores.remove_name(f"{realm_id}.sqlite{side}", missing_ok=True)
        except (OSError, RootDirError) as exc:
            raise PlaceError(f"the old store's -wal or -shm file in {stores.path} could not be removed: {exc}",
                             intact=False) from exc

    def journal_head(self, name: str) -> tuple[int, str]:
        """(last seq, last hash) of the journal at journal/<name>; JournalCopyError if it isn't one."""
        from boxmunge.identity.backup import JOURNAL_LIMIT
        from boxmunge.identity.journal_copies import parse
        parsed = parse(self._journals().read(name, JOURNAL_LIMIT), f"journal/{name}")
        return parsed.last_seq, parsed.last_hash

    def place_journal(self, name: str, plain_fd: int, *, replace: bool = False) -> None:
        """A journal copy at journal/<name>: where none is (a rebuilt box, §9.2.3), or with
        `replace` over a rolled-back journal the copy extends (the restore checked that)."""
        journals = self._journals()
        with journals.new_file(name, replace=replace, mode=0o600, owner=journals.owner()) as fd:
            _copy(plain_fd, fd)


def wait_for_realm(idp: AdminClient, realm: str, *, wait: float = READY_WAIT_SECONDS,
                   sleep=time.sleep, clock=time.monotonic) -> dict:
    """realm.status once the admin socket answers again after a start."""
    deadline = clock() + wait
    while True:
        try:
            return idp.call("realm.status", {"realm": realm})
        except IdentityRefusal as exc:
            if exc.op not in ("connect", "exchange") and exc.code != "internal":
                raise
            if clock() >= deadline:
                raise IdpRuntimeError(f"The identity service didn't answer within {wait:g} s of starting "
                                    f"({exc.message}). Check boxmunge health; the realm stays paused until "
                                    f"the restore is finalised.") from exc
        sleep(1)
