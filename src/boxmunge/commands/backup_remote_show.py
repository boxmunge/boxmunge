# SPDX-License-Identifier: Apache-2.0
"""backup-remote show: the off-site remote, its retention and last sync.

Read-only, and allowed in the deploy shell. The key ID is shown by its
last four characters only (offsite_remote.mask), the secret key only as
"set", and a backup_remote that is an inline rclone connection string
(which can carry keys) not at all. When this user cannot read rclone.conf
the rest is still shown.
"""
from __future__ import annotations

import sys

from boxmunge.backup_evidence import sync_evidence
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.offsite_remote import CREDENTIALS, mask, sections, split_remote
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

SET_HINT = "sudo boxmunge-server backup-remote set"


def _inline(remote: str) -> bool:
    """An rclone connection string (`:b2,account=...:bucket`) rather than a named remote."""
    name, _ = split_remote(remote)
    return not name or any(c in name for c in ",=")


def _row(label: str, value: str) -> None:
    print(f"  {label + ':':<13}{value}")


def _backend(paths: BoxPaths, name: str) -> None:
    conf = paths.rclone_config
    try:
        text = read_text_nofollow(conf)
    except PermissionError:
        _row("backend", f"not shown: {conf} cannot be read as this user (it is root:deploy "
                        f"0640); run show as the supervisor account to see it")
        return
    except (OSError, UnicodeDecodeError) as e:
        _row("backend", f"not shown: {conf} cannot be read ({e})")
        return
    section = sections(text).get(name)
    if section is None:
        _row("backend", f"MISSING: {conf} has no [{name}] section, so backup-sync fails. "
                        f"Set the remote up again: {SET_HINT}")
        return
    backend = section.get("type", "")
    _row("backend", backend or "(no type set)")
    for label in ("provider", "region", "endpoint", "hard_delete"):
        if label in section:
            _row(label, section[label])
    key_id_field, key_field = CREDENTIALS.get(backend, ("", ""))
    if key_id_field:
        value = section.get(key_id_field)
        _row("key ID", mask(value) if value else "(not set)")
    if key_field:   # never any of the key itself: "set" says all show needs to
        _row("key", "set" if section.get(key_field) else "(not set)")


def _retention(config: dict) -> str:
    if config.get("backup_remote_max_age") is not None:
        return (f"{config['backup_remote_max_age']} (backup_remote_max_age): the nightly "
                f"backup-sync deletes off-site snapshots older than this")
    if config.get("backup_remote_lifecycle") is not None:
        return (f"{config['backup_remote_lifecycle']} (backup_remote_lifecycle): the bucket's "
                f"own lifecycle rule expires them")
    return "none: the off-site archive grows without bound (health warns: offsite-retention)"


def _last_sync(paths: BoxPaths) -> None:
    try:
        record = sync_evidence(paths)
    except StateError as e:
        _row("last sync", f"unknown: {e}")
        return
    _row("last success", record.synced_at.isoformat(timespec="seconds")
         if record.synced_at else "never (no scheduled sync has succeeded with a remote)")
    if record.failing_since is not None:
        failed_at = record.failed_at or record.failing_since
        _row("last run", f"FAILED at {failed_at.isoformat(timespec='seconds')} "
                         f"(failing since {record.failing_since.isoformat(timespec='seconds')}): "
                         f"{record.failure or 'no cause recorded'}")
    elif record.synced_at is not None:
        _row("last run", "succeeded")


def run_show(paths: BoxPaths) -> int:
    try:
        config = load_config(paths)
    except ConfigError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    remote = config.get("backup_remote") or ""
    if not remote:
        print("No off-site remote is configured (backup_remote is unset): snapshots stay "
              f"on this box only.\nSet one up: {SET_HINT}")
        return 0
    if _inline(remote):
        print("Off-site remote:")
        _row("remote", "an inline rclone connection string; not shown, as it can hold keys")
    else:
        name, where = split_remote(remote)
        bucket, _, path = where.partition("/")
        print("Off-site remote:")
        _row("remote", f"{name}  (backup_remote: {remote})")
        _backend(paths, name)
        _row("bucket", bucket)
        _row("path", path or "(the bucket's top)")
    _row("retention", _retention(config))
    _last_sync(paths)
    return 0
