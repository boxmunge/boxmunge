# SPDX-License-Identifier: Apache-2.0
"""`config/identity/realms.json`: which projects belong to which realm.

Derived state (brief §4.1): rebuilt by `identity reconcile`, never restored,
never in a backup or the upgrade stash, and not a grant format. Root owns it
(root:root 0600 in a root-only 0700 directory). Every read checks owner, mode
and file type without following links; every write is atomic with a directory
fsync. Any shape it doesn't recognise is refused, naming reconcile: a missing,
stale or truncated file never leads to a removal.

Shape: {"schema_version": 1, "realms": {realm: Entry}}, where Entry is
{id, auth_host, brand_digest, brand_assets, state, revision, members, intent}
and members maps project -> {client_id, staging_client_id, deployed, pending,
state}. Every key is required; keys a later release added are kept at each level. `deployed` and `pending` are identity blocks (`membership.block_for`)
taken from root-held releases, or null.
"""
from __future__ import annotations

import json
import os
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.fs_walk import open_dir_path
from boxmunge.identity import auth_host_list
from boxmunge.state import StateError

SCHEMA_VERSION = 1
FILE_NAME = "realms.json"
_ENTRY_KEYS = {"id", "auth_host", "brand_digest", "brand_assets", "state", "revision", "members", "intent"}
_MEMBER_KEYS = {"client_id", "staging_client_id", "deployed", "pending", "state"}
_MEMBER_STATES = ("active", "adopted")
_INTENT_KEYS = {"op", "project", "block_digest", "started", "release", "created_clients"}
# A release must read a new op one release before any release writes it: a box that goes back with
# such an intent open would otherwise find its realms.json unreadable.
_INTENT_OPS = ("join", "update", "leave")
_REALM_STATES = ("ready", "retired")
_READ_LIMIT = 4 * 1024 * 1024
FILE_LOCK_NAME = "identity-realms-file.lock"
FILE_LOCK_WAIT_SECONDS = 15


class RealmsFileError(Exception):
    """realms.json is missing, unreadable or not in the shape this release writes."""


def identity_dir(paths) -> Path:
    return paths.config / "identity"


def realms_path(paths) -> Path:
    return identity_dir(paths) / FILE_NAME


def _reconcile_fix(realm: str | None) -> str:
    target = realm or "<realm>"
    return f"Nothing was changed. Run: sudo boxmunge-server identity reconcile {target}"


def _open_identity_dir(paths, create: bool) -> int:
    parent = open_dir_path(paths.config)
    try:
        if create:
            try:
                os.mkdir("identity", 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        fd = os.open("identity", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    finally:
        os.close(parent)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        os.close(fd)
        raise RealmsFileError(f"{identity_dir(paths)} must be owned by root with mode 0700 "
                              f"(found uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):04o}). "
                              f"Run: sudo chown root:root {identity_dir(paths)} && "
                              f"sudo chmod 0700 {identity_dir(paths)}")
    return fd


def load(paths) -> dict | None:
    """The parsed file, or None when it doesn't exist. Anything else wrong raises."""
    try:
        dir_fd = _open_identity_dir(paths, create=False)
    except FileNotFoundError:
        return None
    try:
        try:
            fd = os.open(FILE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RealmsFileError(f"{realms_path(paths)} can't be opened ({exc.strerror}). "
                                  f"{_reconcile_fix(None)}") from exc
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 \
                    or st.st_nlink != 1:
                raise RealmsFileError(f"{realms_path(paths)} must be a regular root-owned file with mode 0600. "
                                      f"{_reconcile_fix(None)}")
            raw = f.read(_READ_LIMIT + 1)
    finally:
        os.close(dir_fd)
    if len(raw) > _READ_LIMIT:
        raise RealmsFileError(f"{realms_path(paths)} is larger than {_READ_LIMIT} bytes. {_reconcile_fix(None)}")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RealmsFileError(f"{realms_path(paths)} is not valid JSON (truncated?). {_reconcile_fix(None)}") from None
    problem = shape_problem(data)
    if problem:
        raise RealmsFileError(f"{realms_path(paths)}: {problem}. {_reconcile_fix(None)}")
    return data


def empty() -> dict:
    return {"schema_version": SCHEMA_VERSION, "realms": {}}


def shape_problem(data) -> str | None:
    if not isinstance(data, dict) or not {"schema_version", "realms"} <= set(data):
        return "top level needs {schema_version, realms}"
    if data["schema_version"] != SCHEMA_VERSION or isinstance(data["schema_version"], bool):
        return f"schema_version {data['schema_version']!r} is not {SCHEMA_VERSION}"
    if not isinstance(data["realms"], dict):
        return "realms must be a mapping"
    for name, entry in data["realms"].items():
        if not isinstance(entry, dict) or not _ENTRY_KEYS <= set(entry):
            return f"realm {name} needs the keys {sorted(_ENTRY_KEYS)}"
        if entry["state"] not in _REALM_STATES or not isinstance(entry["revision"], int):
            return f"realm {name} has an unknown state or a non-integer revision"
        if not isinstance(entry["brand_assets"], list) or not isinstance(entry["members"], dict):
            return f"realm {name} has malformed brand_assets or members"
        if entry["intent"] is not None and (not isinstance(entry["intent"], dict)
                                            or not _INTENT_KEYS <= set(entry["intent"])
                                            or entry["intent"]["op"] not in _INTENT_OPS):
            return f"realm {name} has a malformed intent"
        for project, member in entry["members"].items():
            if not isinstance(member, dict) or not _MEMBER_KEYS <= set(member) or member["state"] not in _MEMBER_STATES:
                return f"realm {name} member {project} is malformed"
            for key in ("deployed", "pending"):
                if member[key] is not None and not isinstance(member[key], dict):
                    return f"realm {name} member {project} {key} must be a block or null"
    return None


def save(paths, data: dict) -> None:
    """Write atomically: temp file, fsync, rename, directory fsync. Then the
    deploy-readable auth-host list (auth_host_list) is rewritten if the auth
    hosts changed; every caller holds file_lock."""
    problem = shape_problem(data)
    if problem:
        raise ValueError(f"refusing to write realms.json: {problem}")
    body = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
    dir_fd = _open_identity_dir(paths, create=True)
    tmp = f".{FILE_NAME}.{os.urandom(6).hex()}.tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(body)
                f.flush()
                os.fchmod(f.fileno(), 0o600)
                os.fsync(f.fileno())
            os.rename(tmp, FILE_NAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    auth_host_list.write(paths, data)


@contextmanager
def file_lock(paths) -> Iterator[None]:
    """The box-wide realms.json lock: every read-modify-write of the file holds it.

    Lock order: project -> realm -> realms-file -> caddy. A realm lock alone
    doesn't serialise the file, which holds every realm: two deploys into two
    realms would otherwise each save a whole file and lose the other's entry.
    Held only for one load-merge-save (save_realm), never across an IdP call.
    """
    from boxmunge.lock_file import LockBusy, root_lock_bounded
    deadline = time.monotonic() + FILE_LOCK_WAIT_SECONDS
    try:
        with root_lock_bounded(paths, paths.upgrade_root / FILE_LOCK_NAME, deadline):
            yield
    except LockBusy:
        raise RealmsFileError(f"{realms_path(paths)} stayed locked for {FILE_LOCK_WAIT_SECONDS} s by another "
                              f"identity change. Nothing was changed. Retry in a minute.") from None


def put_entry(data: dict, realm: str, entry: dict) -> None:
    """Make `entry` the realm's, keeping the keys a later release added to the one it replaces
    and to the members both have. Only for the same realm, and a member's only with the same
    client: another one under that name is new."""
    before = data["realms"].get(realm)
    if before is not None and before["id"] == entry["id"]:
        _keep_later(entry, before, _ENTRY_KEYS)
        for project in entry["members"].keys() & before["members"].keys():
            member, was = entry["members"][project], before["members"][project]
            if member["client_id"] == was["client_id"]:
                _keep_later(member, was, _MEMBER_KEYS)
    data["realms"][realm] = entry


def _keep_later(new: dict, before: dict, known: set[str]) -> None:
    for key in before.keys() - known:
        new.setdefault(key, before[key])


def save_realm(paths, realm: str, entry: dict | None) -> None:
    """Save one realm's entry (None: drop it) into the file as it is now.

    Reloads under the file lock and replaces only `realm`, so another realm's
    concurrent change survives. The caller holds `realm`'s realm lock, so its
    entry is the only writer of that key. A file that can't be read is refused
    (RealmsFileError naming reconcile), never replaced.
    """
    with file_lock(paths):
        data = load(paths) or empty()
        if entry is None:
            data["realms"].pop(realm, None)
        else:
            put_entry(data, realm, entry)
        save(paths, data)


def new_entry(realm_id: str, auth_host: str, revision: int) -> dict:
    return {"id": realm_id, "auth_host": auth_host, "brand_digest": None, "brand_assets": [],
            "state": "ready", "revision": revision, "members": {}, "intent": None}


def new_member(client_id: str | None, staging_client_id: str | None, state: str = "active") -> dict:
    return {"client_id": client_id, "staging_client_id": staging_client_id,
            "deployed": None, "pending": None, "state": state}


def realm_of(data: dict, project: str) -> str | None:
    """The realm `project` is a member of (deployed or pending), or None."""
    found = [name for name, entry in data["realms"].items() if project in entry["members"]]
    if len(found) > 1:
        raise RealmsFileError(f"project {project} is a member of several realms ({', '.join(sorted(found))}). "
                              f"{_reconcile_fix(found[0])}")
    return found[0] if found else None


def auth_hosts(paths) -> dict[str, str]:
    """Auth host -> realm name for every realm on the box (P2 reserves these).

    Raises StateError when realms.json is unreadable or malformed. A missing
    file is also StateError: callers check that the file exists first.
    """
    try:
        data = load(paths)
    except (RealmsFileError, OSError) as exc:
        raise StateError(str(exc)) from exc
    if data is None:
        raise StateError(f"{realms_path(paths)} does not exist.")
    return auth_host_list.from_realms(data)
