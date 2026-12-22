# SPDX-License-Identifier: Apache-2.0
"""Each alert channel's last attempt, one record per channel and writer.

state/alert-channels/<name>.json is root's record: {at, ok, reason,
retry_after}, when root last sent to the channel, whether it was delivered,
why not (a reason built without secrets), and until when a 429 asked to be
left alone. Health and settings.get show only this one, and trust it as
root_health trusts root's health record: a regular, singly linked file owned
by root that group and other cannot write. deploy can write state/, so it
can remove or rename the file but not make one; a file it made or changed is
"not trusted", never shown as root's.

Any other writer (notify run as deploy) records to <name>.deploy.json. That
file is read for one thing only, a 429's backoff, and like every backoff it
is clamped to BACKOFF_MAX from now: a forged far-future retry_after can mute
a channel for an hour at most, and a forged `ok` is never shown. A record
dated in the future is refused.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxmunge.alert_channels import NAME_PATTERN
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.paths import BoxPaths

TRUSTED_UID = 0   # tests point it at their own uid
BACKOFF_MAX = timedelta(hours=1)
FUTURE_SLACK = timedelta(minutes=1)
# How long a configured channel may go without root's record before health warns.
UNRECORDED_GRACE = timedelta(days=1)
_READ_LIMIT = 16 * 1024


class StatusError(ValueError):
    """A channel's record cannot be used; the message names the file and
    the fix (it never holds a secret)."""


@dataclass(frozen=True)
class Status:
    at: datetime                     # UTC
    ok: bool
    reason: str | None
    retry_after: datetime | None     # UTC; set by a 429, at most BACKOFF_MAX from now


def _check(name: str) -> str:
    if not re.fullmatch(NAME_PATTERN, name):
        raise ValueError("an alert channel name must match " + NAME_PATTERN)
    return name


def path(paths: BoxPaths, name: str) -> Path:
    """Root's record of the channel."""
    return paths.alert_channel_state / f"{_check(name)}.json"


def deploy_path(paths: BoxPaths, name: str) -> Path:
    """Any other writer's record of the channel (its backoff only is read)."""
    return paths.alert_channel_state / f"{_check(name)}.deploy.json"


def _when(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} is not a timestamp")
    when = datetime.fromisoformat(value)
    if when.tzinfo is None:
        raise ValueError(f"{field} has no timezone")
    return when


def _fix(file: Path) -> str:
    return f"remove {file}; the next alert writes a new one"


def _load(file: Path, now: datetime, *, trusted: bool) -> Status | None:
    try:
        fd = open_regular_nofollow(file, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise StatusError(f"{file} is unreadable ({type(e).__name__}): {_fix(file)}") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if trusted and (st.st_uid != TRUSTED_UID or stat.S_IMODE(st.st_mode) & 0o022):
            raise StatusError(f"{file} is not root's alone, so it is not trusted: {_fix(file)}")
        data = f.read(_READ_LIMIT + 1)
    try:
        if len(data) > _READ_LIMIT:
            raise ValueError("it is too large")
        doc = json.loads(data.decode("utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("ok"), bool):
            raise ValueError("it is not a status record")
        reason = doc.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise ValueError("reason is not text")
        at = _when(doc.get("at"), "at")
        retry = doc.get("retry_after")
        retry_after = None if retry is None else _when(retry, "retry_after")
    except (ValueError, UnicodeDecodeError) as e:
        detail = str(e) if type(e) is ValueError else type(e).__name__
        raise StatusError(f"{file} is unreadable ({detail}): {_fix(file)}") from None
    if at - now > FUTURE_SLACK:
        raise StatusError(f"{file} is dated in the future, so it is not trusted: {_fix(file)}")
    if retry_after is not None:
        retry_after = min(retry_after, now + BACKOFF_MAX)
    return Status(at, doc["ok"], reason, retry_after)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def read(paths: BoxPaths, name: str, now: datetime | None = None) -> Status | None:
    """Root's last attempt for the channel, or None when it has none. Raises
    StatusError when the record is there but cannot be used or trusted."""
    return _load(path(paths, name), now or _now(), trusted=True)


def last_attempt(paths: BoxPaths, name: str,
                 now: datetime | None = None) -> tuple[Status | None, str | None]:
    """(root's record, None), or (None, why there is none to show and the
    fix), for health and settings.get. A record that cannot be read or
    trusted, or none at all for a channel in a config older than
    UNRECORDED_GRACE, is a problem: removing the file must never make a
    failing channel look fine. (A channel added within the grace, or never
    sent to since boxmunge.yml last changed, shows (None, None).)"""
    now = now or _now()
    try:
        found = read(paths, name, now)
    except StatusError as e:
        return None, f"status unreadable: {e}"
    if found is None and _config_older_than(paths, now - UNRECORDED_GRACE):
        return None, (f"root has no record of any alert to this channel ({path(paths, name)} "
                      f"is missing): root never sent it one, or the record was removed. Send a "
                      f"test alert from the dashboard, or run test-alert as root")
    return found, None


def _config_older_than(paths: BoxPaths, when: datetime) -> bool:
    """Whether boxmunge.yml (root's; deploy cannot touch it) last changed
    before `when`. Unreadable counts as old: the row then warns."""
    try:
        changed = datetime.fromtimestamp(os.stat(paths.config_file).st_mtime, timezone.utc)
    except OSError:
        return True
    return changed < when


def backoff_until(paths: BoxPaths, name: str, now: datetime) -> tuple[datetime | None, list[str]]:
    """The latest 429 backoff either record holds that is still running
    (each at most BACKOFF_MAX from now), and why a record could not be read."""
    until: datetime | None = None
    problems: list[str] = []
    for file, trusted in ((path(paths, name), True), (deploy_path(paths, name), False)):
        try:
            found = _load(file, now, trusted=trusted)
        except StatusError as e:
            problems.append(str(e))
            continue
        if found and found.retry_after and found.retry_after > now:
            until = found.retry_after if until is None else max(until, found.retry_after)
    return until, problems


def record(paths: BoxPaths, name: str, *, at: datetime, ok: bool, reason: str | None,
           retry_after: datetime | None = None) -> None:
    """Write this writer's record of the attempt: root's, root:<state group>
    0640; anyone else's to deploy_path. Raises OSError when it cannot."""
    doc = {"at": at.isoformat(), "ok": ok, "reason": reason,
           "retry_after": None if retry_after is None else retry_after.isoformat()}
    data = (json.dumps(doc) + "\n").encode()
    if os.geteuid() == TRUSTED_UID:
        paths.state.mkdir(parents=True, exist_ok=True)   # there on a box; tests start bare
        group = os.lstat(paths.state).st_gid
        atomic_write_bytes(path(paths, name), data, 0o640, owner=(os.geteuid(), group))
    else:
        atomic_write_bytes(deploy_path(paths, name), data, 0o640)


def forget(paths: BoxPaths, name: str) -> None:
    """Remove both records of the channel (it was cleared or replaced)."""
    unlink_nofollow(path(paths, name), missing_ok=True)
    unlink_nofollow(deploy_path(paths, name), missing_ok=True)
