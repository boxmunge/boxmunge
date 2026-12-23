# SPDX-License-Identifier: Apache-2.0
"""`config/identity-auth-hosts.json`: every identity realm's auth host, for deploy.

realms.json is root's alone (config/identity is 0700), but deploy writes a
project's Caddy site and must refuse a host an identity realm signs in on
(reserved_hosts.held). So realms.save derives this list, under the
realms-file lock, each time the auth hosts change: root:deploy 0640 in
root:deploy 0750 config/, which deploy can read and not write.

Shape: {"schema_version": 1, "auth_hosts": {host: realm}}. A missing file
means no realm has an auth host. A file that cannot be read or whose shape
is not exactly this is a StateError: never "nothing reserved".
"""
from __future__ import annotations

import json
from typing import TYPE_CHECKING

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.fs_walk import deploy_ids, running_as_root
from boxmunge.state import StateError

if TYPE_CHECKING:
    from pathlib import Path

    from boxmunge.paths import BoxPaths

NAME = "identity-auth-hosts.json"
SCHEMA_VERSION = 1
MODE = 0o640
_READ_LIMIT = 1024 * 1024


def path(paths: BoxPaths) -> Path:
    return paths.config / NAME


def from_realms(data: dict) -> dict[str, str]:
    """Auth host -> realm (the first realm by name, as realms.auth_hosts)."""
    out: dict[str, str] = {}
    for name, entry in sorted(data["realms"].items()):
        out.setdefault(entry["auth_host"], name)
    return out


def _body(hosts: dict[str, str]) -> bytes:
    doc = {"schema_version": SCHEMA_VERSION, "auth_hosts": dict(sorted(hosts.items()))}
    return (json.dumps(doc, indent=2) + "\n").encode()


def _parse(raw: bytes) -> dict[str, str]:
    """The hosts in the file's bytes; ValueError for anything but this
    release's shape (keys a later release added are fine)."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("is not valid JSON") from None
    hosts = doc.get("auth_hosts") if isinstance(doc, dict) else None
    if (not isinstance(hosts, dict) or doc.get("schema_version") != SCHEMA_VERSION
            or isinstance(doc["schema_version"], bool)
            or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in hosts.items())):
        raise ValueError(f"is not {{schema_version: {SCHEMA_VERSION}, auth_hosts: {{host: realm}}}}")
    return hosts


def _lists(raw: bytes, hosts: dict[str, str]) -> bool:
    """True when the file already lists exactly `hosts`; one this release
    can't read doesn't, and is derived again."""
    try:
        return _parse(raw) == hosts
    except ValueError:
        return False


def _owner() -> tuple[int, int] | None:
    """(0, deploy's gid) as root; None off a box (the writer keeps it)."""
    if not running_as_root():
        return None
    ids = deploy_ids()
    if ids is None:
        raise StateError(f"there is no deploy user, so {NAME} cannot be made root:deploy; "
                         f"run the install's bootstrap first")
    return 0, ids[1]


def write(paths: BoxPaths, data: dict) -> None:
    """Rewrite the list from realms.json's data when its hosts differ (an
    unchanged list keeps what a later release added to it). The caller holds the realms-file lock
    (realms.save runs under it)."""
    hosts = from_realms(data)
    try:
        current = read_bytes_nofollow(path(paths), limit=_READ_LIMIT)
    except FileNotFoundError:
        current = None
    except OSError as e:
        raise StateError(f"{path(paths)} cannot be read ({e.strerror}); it is rewritten from "
                         f"realms.json by: sudo boxmunge-server identity reconcile <realm>") from e
    if current is None or not _lists(current, hosts):
        atomic_write_bytes(path(paths), _body(hosts), MODE, _owner(), refuse_link=True)


def read(paths: BoxPaths) -> dict[str, str]:
    """Auth host -> realm. {} when the file does not exist; StateError when
    it cannot be read or its shape is wrong."""
    where = path(paths)
    fix = "Run: sudo boxmunge-server identity reconcile <realm> (it rewrites the list)"
    try:
        raw = read_bytes_nofollow(where, limit=_READ_LIMIT)
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise StateError(f"{where} cannot be read ({e.strerror or e}). {fix}") from e
    try:
        return _parse(raw)
    except ValueError as e:
        raise StateError(f"{where} {e}. {fix}") from None
