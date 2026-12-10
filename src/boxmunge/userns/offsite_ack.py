# SPDX-License-Identifier: Apache-2.0
"""A short-lived, root-only acknowledgement of migrating without off-site backups."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from typing import Callable

from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.config import load_config
from boxmunge.fileutil import atomic_write_bytes, fsync_dir
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths
from boxmunge.userns.journal import Journal, JournalError, State, _checked_dir, load_journal, state
from boxmunge.userns.switch import MigrationError

ACK_FILE = "userns-offsite-ack.json"
REMEDY = ("no off-site backup acknowledgement: type YES at the migration prompt, or ask a "
          "supervisor to run with --accept-no-offsite-backup")


def requires_ack(paths: BoxPaths) -> bool:
    journal = load_journal(paths)
    at = state(journal)
    if at not in (State.NONE, State.ROLLED_BACK, State.MIGRATING):
        return False
    if at is State.MIGRATING and "offsite-ack" in journal.items:
        return False
    return not load_config(paths, strict=True).get("backup_remote")


def _require_supervisor(how: str) -> None:
    if os.geteuid() != 0 or (how == "flag" and os.environ.get("SUDO_USER") == "deploy"):
        raise MigrationError("--accept-no-offsite-backup is for a root supervisor, not deploy")


def record_ack(paths: BoxPaths, *, how: str, by: str, target: str) -> dict:
    _require_supervisor(how)
    if how not in ("typed", "flag") or not by or not target:
        raise MigrationError("invalid no-offsite-backup acknowledgement")
    _checked_dir(paths, create=True)
    doc = {"version": 1, "accepted_at": datetime.now(timezone.utc).isoformat(),
           "by": by, "how": how, "target": target}
    params = {k: doc[k] for k in ("how", "by", "target")}
    # Root may append to the installed append-only log using O_APPEND.
    # Fail closed before creating an acknowledgement if that append fails.
    try:
        AuditLog(paths.audit_log, create=False).append(
            audit_record(by, "userns.offsite_ack", "accepted", params=params))
    except AuditError as e:
        raise MigrationError(f"cannot record the acknowledgement in the audit log: {e}") from e
    atomic_write_bytes(paths.upgrade_root / ACK_FILE,
                       (json.dumps(doc, sort_keys=True) + "\n").encode(), mode=0o600,
                       owner=(os.geteuid(), os.getegid()))
    log_operation("userns", "userns.offsite_ack: migration accepted without off-site backup",
                  paths, detail=params)
    return doc


def _read_ack(paths: BoxPaths, target: str) -> dict:
    path = paths.upgrade_root / ACK_FILE
    _checked_dir(paths, create=False)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise MigrationError(f"{REMEDY}: {e}") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600):
            raise JournalError(f"{path} must be a root-owned regular file with mode 0600")
        try:
            doc = json.load(f)
            accepted = datetime.fromisoformat(doc["accepted_at"])
            age = datetime.now(timezone.utc) - accepted
            valid = (doc["version"] == 1 and doc["how"] in ("typed", "flag")
                     and isinstance(doc["by"], str) and bool(doc["by"])
                     and doc["target"] == target and timedelta() <= age <= timedelta(hours=24))
        except (KeyError, TypeError, ValueError) as e:
            raise MigrationError(REMEDY) from e
    if not valid:
        raise MigrationError(f"{REMEDY} (the recorded acknowledgement expired or names another target)")
    return doc


def consume_ack(paths: BoxPaths, journal: Journal, save: Callable[[], None], *,
                target: str | None = None) -> None:
    """Validate before worker removal; journal durably before deleting the token."""
    if load_config(paths, strict=True).get("backup_remote"):
        return
    if "offsite-ack" not in journal.items:
        doc = _read_ack(paths, target if target is not None else
                        journal.items.get("upgrade-step", "manual"))
        journal.items["offsite-ack"] = f"{doc['accepted_at']} by={doc['by']} how={doc['how']}"
        save()
    path = paths.upgrade_root / ACK_FILE
    if os.path.lexists(path):
        unlink_nofollow(path, missing_ok=True)
        fsync_dir(paths.upgrade_root)
