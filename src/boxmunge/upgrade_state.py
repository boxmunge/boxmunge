# SPDX-License-Identifier: Apache-2.0
"""Upgrade state management — blocklist and probation.

Reads and writes JSON state files in /opt/boxmunge/upgrade-state/.
Used by the bash shim (via CLI wrappers) and Python commands.
"""
from __future__ import annotations

import fcntl
import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, TYPE_CHECKING

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, read_text_nofollow
from boxmunge.fs_walk import deploy_ids, running_as_root
from boxmunge.lock_file import give_back_to_root

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class UpgradeStateError(OSError):
    """A file in upgrade-state/ is not a plain regular file, or cannot be read."""

    @classmethod
    def of(cls, path: Path, e: OSError) -> UpgradeStateError:
        detail = e.strerror or str(e)
        return cls(detail if str(path) in detail else f"{path}: {detail}")


class UpgradeStateUnreadable(UpgradeStateError):
    """A file in upgrade-state/ exists but this user may not read it."""


# What each state file holds, so an error can say how to repair it.
_REPAIR = {
    "blocklist.json": "it must be a JSON object mapping each version this box refuses "
                      "to install to why ({}: none). Repair it as root; deleting it "
                      "forgets every refused version",
    "probation.json": "it records an upgrade still on probation. Repair it as root, or "
                      "delete it to end probation",
}


def _read_json(path: Path) -> dict[str, Any]:
    """Read a JSON object file. Returns empty dict if missing.

    upgrade-state/ is deploy-writable and root reads it, so the file is
    opened without following a link and without blocking on a FIFO
    (read_text_nofollow). That, text that is not UTF-8 or not a JSON object
    is an UpgradeStateError naming the file: guessing at its contents could
    install a version this box refused, or skip a probation rollback.
    """
    import logging
    try:
        data = json.loads(read_text_nofollow(path))
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as e:
        raise UpgradeStateError(
            f"{path} is not valid JSON ({e}); {_REPAIR[path.name]}") from e
    except UnicodeDecodeError as e:
        raise UpgradeStateError(
            f"{path} is not UTF-8 text ({e.reason}); inspect it and repair or remove it") from e
    except PermissionError as e:
        raise UpgradeStateUnreadable.of(path, e) from e
    except OSError as e:
        logging.getLogger("boxmunge").error("Cannot read %s: %s", path, e)
        raise UpgradeStateError.of(path, e) from e
    if not isinstance(data, dict):
        raise UpgradeStateError(f"{path} is not a JSON object; {_REPAIR[path.name]}")
    return data


def _write_json(path: Path, data: dict[str, Any], **perms: Any) -> None:
    """Write JSON atomically. A link or FIFO deploy left at the name needs no
    refusal: rename(2) replaces the name itself, never opening or following
    what is there. (Deploy can still make a write fail, e.g. with a
    directory at the name, as it can remove any file here.) ``perms`` are
    atomic_write_bytes's mode and owner."""
    atomic_write_bytes(path, (json.dumps(data, indent=2) + "\n").encode(), **perms)


# --- Blocklist ---
#
# blocklist.json is deploy-writable (upgrade-state/ is), so each version the
# upgrade shim blocklists is also recorded in root-only upgrade-root/
# (blocklist-record.json). An entry without a record was not written by an
# upgrade on this box (or by one before the record existed): auto-update
# says so when it skips a release for it (boxmunge.blocklisted_update).

def is_blocklisted(paths: BoxPaths, version: str) -> bool:
    return version in _read_json(paths.blocklist)


def add_to_blocklist(paths: BoxPaths, version: str, reason: str) -> None:
    entry = {"reason": reason, "failed_at": datetime.now(timezone.utc).isoformat()}
    record = _read_record(paths)
    record[version] = entry
    _write_record(paths, record)
    data = _read_json(paths.blocklist)
    data[version] = entry
    _write_json(paths.blocklist, data)


def remove_from_blocklist(paths: BoxPaths, version: str) -> None:
    data = _read_json(paths.blocklist)
    data.pop(version, None)
    _write_json(paths.blocklist, data)
    record = _read_record(paths)
    if version in record:
        del record[version]
        _write_record(paths, record)


def recorded_blocklisting(paths: BoxPaths, version: str) -> dict[str, Any] | None:
    """Root's record of blocklisting ``version`` ({reason, failed_at}), or
    None when no upgrade on this box recorded one. Root only."""
    entry = _read_record(paths).get(version)
    if entry is not None and not (isinstance(entry, dict)
                                  and isinstance(entry.get("reason"), str)):
        raise UpgradeStateError(f"{paths.blocklist_record}: the entry for {version} is not "
                                f"{{reason, failed_at}}; inspect it and repair or remove it")
    return entry


def _read_record(paths: BoxPaths) -> dict[str, Any]:
    path = paths.blocklist_record
    try:
        data = json.loads(read_text_nofollow(path))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:  # UnicodeDecodeError, JSONDecodeError: ValueErrors
        raise UpgradeStateError(f"{path} cannot be read ({e}); inspect it and repair or "
                                f"remove it") from e
    if not isinstance(data, dict):
        raise UpgradeStateError(f"{path} is not a JSON object; inspect it and repair or remove it")
    return data


def ensure_upgrade_root(paths: BoxPaths) -> None:
    """upgrade-root/, made root's 0700 if missing (atomic_write_bytes would
    make a missing parent deploy's); a symlink there is refused."""
    if paths.upgrade_root.is_symlink():
        raise UpgradeStateError(f"{paths.upgrade_root} is a symlink; refusing to use it "
                                "as root. Remove it and re-run.")
    paths.upgrade_root.mkdir(mode=0o700, parents=True, exist_ok=True)


def _write_record(paths: BoxPaths, record: dict[str, Any]) -> None:
    ensure_upgrade_root(paths)
    atomic_write_bytes(paths.blocklist_record, (json.dumps(record, indent=2) + "\n").encode(),
                       0o600, (os.geteuid(), os.getegid()), refuse_link=True)


# --- Probation ---

def read_probation(paths: BoxPaths) -> dict[str, Any] | None:
    data = _read_json(paths.probation)
    return data if data else None


def write_probation(paths: BoxPaths, version: str, previous_slot: str, *, hours: int = 6) -> None:
    """root:deploy 0660, as install.sh leaves every upgrade-state file: the
    shim (root) writes it, and deploy reads it to end probation early (#107).
    Off a box (not root, or no deploy user) it stays the writer's."""
    now = datetime.now(timezone.utc)
    ids = deploy_ids() if running_as_root() else None
    _write_json(paths.probation, {
        "version": version,
        "started_at": now.isoformat(),
        "expires_at": (now + timedelta(hours=hours)).isoformat(),
        "previous_slot": previous_slot,
    }, mode=0o660, owner=(0, ids[1]) if ids else None)


def clear_probation(paths: BoxPaths) -> None:
    paths.probation.unlink(missing_ok=True)


# --- Upgrade lock ---

class UpgradeInProgress(Exception):
    """upgrade.lock is held: the upgrade shim is running."""


@contextmanager
def upgrade_lock(paths: BoxPaths, *, wait: float = 0) -> Iterator[None]:
    """Hold the lock the upgrade shim takes, waiting up to ``wait`` seconds.

    Raises UpgradeInProgress if it is still held then. upgrade.lock is in root-only
    upgrade-root/, so deploy cannot replace it to let two upgrades run, and
    every shim an upgrade may start from (0.11.0 on) holds it. It is opened
    with open_regular_nofollow, so a planted link or FIFO is an
    UpgradeStateError naming it, instead of root opening some other file or
    blocking on the FIFO.
    """
    if paths.upgrade_root.is_symlink():
        raise UpgradeStateError(f"{paths.upgrade_root} is a symlink; refusing to use it "
                                "as root. Remove it and re-run.")
    try:
        paths.upgrade_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as e:
        raise UpgradeStateError.of(paths.upgrade_root, e) from e
    path = paths.upgrade_lock
    try:
        fd = open_regular_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    except OSError as e:
        raise UpgradeStateError.of(path, e) from e
    try:
        # Whoever owns the file can hold it, and stall every upgrade.
        owner = os.fstat(fd).st_uid
        if owner != os.geteuid():
            raise UpgradeStateError(f"{path} is owned by uid {owner}, not {os.geteuid()}, so "
                                    "another user may be holding it to stall upgrades; refusing "
                                    "to lock it. Give it back to root as the supervisor, then "
                                    f"run the command again: {give_back_to_root(path)}")
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as e:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise UpgradeInProgress("an upgrade is in progress") from e
                time.sleep(min(1.0, left))
        yield
    finally:
        os.close(fd)
