# SPDX-License-Identifier: Apache-2.0
"""Each alert channel's last attempt, one file per channel.

state/alert-channels/<name>.json holds {at, ok, reason, retry_after}:
when the last attempt was, whether it was delivered, why not (a reason
built without secrets), and until when a 429 asked to be left alone. The
health rows read it; deliver() reads retry_after before calling a channel.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from boxmunge.alert_channels import NAME_PATTERN
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none, unlink_nofollow
from boxmunge.paths import BoxPaths


class StatusError(ValueError):
    """A channel's status file cannot be read as one."""


@dataclass(frozen=True)
class Status:
    at: datetime                     # UTC
    ok: bool
    reason: str | None
    retry_after: datetime | None     # UTC; set by a 429


def path(paths: BoxPaths, name: str) -> Path:
    if not re.fullmatch(NAME_PATTERN, name):
        raise ValueError("an alert channel name must match " + NAME_PATTERN)
    return paths.alert_channel_state / f"{name}.json"


def _when(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise StatusError(f"{field} is not a timestamp")
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        raise StatusError(f"{field} is not a timestamp") from None
    if when.tzinfo is None:
        raise StatusError(f"{field} has no timezone")
    return when


def read(paths: BoxPaths, name: str) -> Status | None:
    """The channel's last attempt, or None when it has none. Raises
    StatusError (naming the file) when the file is there but unreadable."""
    file = path(paths, name)
    try:
        raw = read_text_nofollow_or_none(file)
        if raw is None:
            return None
        doc = json.loads(raw)
        if not isinstance(doc, dict) or not isinstance(doc.get("ok"), bool):
            raise StatusError("it is not a status record")
        reason = doc.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise StatusError("reason is not text")
        retry = doc.get("retry_after")
        return Status(_when(doc.get("at"), "at"), doc["ok"], reason,
                      None if retry is None else _when(retry, "retry_after"))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        detail = str(e) if isinstance(e, StatusError) else type(e).__name__
        raise StatusError(f"{file} is unreadable ({detail})") from None


def record(paths: BoxPaths, name: str, *, at: datetime, ok: bool, reason: str | None,
           retry_after: datetime | None = None) -> None:
    """Write the channel's last attempt. Raises OSError when it cannot."""
    doc = {"at": at.isoformat(), "ok": ok, "reason": reason,
           "retry_after": None if retry_after is None else retry_after.isoformat()}
    atomic_write_text(path(paths, name), json.dumps(doc) + "\n", 0o640)


def forget(paths: BoxPaths, name: str) -> None:
    """Remove the channel's record (its channel was cleared)."""
    unlink_nofollow(path(paths, name), missing_ok=True)
