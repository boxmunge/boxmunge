# SPDX-License-Identifier: Apache-2.0
"""What boxmunge still has to fetch from CrowdSec's servers, and when it may
next ask them.

install.sh (bootstrap/crowdsec-acquis.sh) runs crowdsec_online_run on every
install and upgrade. Its network steps go to CrowdSec's servers: the hub
index and collections (hub-cdn.crowdsec.net, hub-data.crowdsec.net; cscli
also asks version.crowdsec.net which hub branch to use) and the central API
(api.crowdsec.net). CrowdSec rate-limits a client that calls too often (HTTP
403 from the firewall in front of them), and a client that keeps calling
while blocked may stay blocked longer (CrowdSec's own guidance,
crowdsecurity/crowdsec#4165). So a run makes one attempt, stopping at the
first step that fails, and a failure is recorded here, in root's
upgrade-root/: no later run calls CrowdSec's servers before the recorded time,
90 minutes after the first failure, 6 hours after the second and 24 hours
after each later one. A record that cannot be read means the longest wait
from its last change: when unsure, boxmunge does not call out. A record dated
in the future (a clock that was wrong then, or is now) is re-anchored to now
with the longest wait, so no wait is ever longer than that.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from boxmunge import root_record
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.root_record import RecordError

WHAT = "CrowdSec's pending hub steps"
RECORD_NAME = "crowdsec-online.json"

HUB_INDEX = "hub-index"
CAPI_REGISTER = "capi-register"
COLLECTIONS = ("crowdsecurity/linux", "crowdsecurity/sshd", "crowdsecurity/caddy")
CADDY_COLLECTION = "crowdsecurity/caddy"
# The order a run takes them in: the hub's detection rules before the
# central API registration, which a run reaches only when they are done.
STEPS = (HUB_INDEX, *(f"collection:{c}" for c in COLLECTIONS), CAPI_REGISTER)

RATE_LIMITED = "rate-limited"
NETWORK = "network"
ERROR = "error"
UNREADABLE = "unreadable-record"
CLASSES = (RATE_LIMITED, NETWORK, ERROR, UNREADABLE)

BACKOFF = (timedelta(minutes=90), timedelta(hours=6), timedelta(hours=24))
LONGEST = BACKOFF[-1]
DETAIL_LIMIT = 300
# How far ahead of the clock a record's time may be before it is re-anchored.
CLOCK_SKEW = timedelta(minutes=5)

_RATE_LIMITED = re.compile(r"\b(403|429)\b|forbidden|too many requests|rate.?limit", re.I)
_NETWORK = re.compile(
    r"timed? ?out|timeout|deadline exceeded|connection refused|connection reset|"
    r"no route to host|network is unreachable|no such host|server misbehaving|dial tcp|"
    r"\btls\b|x509|certificate|handshake|unexpected eof", re.I)


def record_path(paths: BoxPaths) -> Path:
    return paths.upgrade_root / RECORD_NAME


def backoff(failures: int) -> timedelta:
    """The wait after the `failures`-th failure in a row (1-based)."""
    if failures < 1:
        raise ValueError(f"failures must be at least 1, not {failures}")
    return BACKOFF[min(failures, len(BACKOFF)) - 1]


def classify(output: str) -> str:
    """RATE_LIMITED, NETWORK or ERROR for what a failed cscli printed."""
    if _RATE_LIMITED.search(output):
        return RATE_LIMITED
    if _NETWORK.search(output):
        return NETWORK
    return ERROR


def describe(step: str) -> str:
    if step == HUB_INDEX:
        return "refresh CrowdSec's hub index"
    if step == CAPI_REGISTER:
        return "register with CrowdSec's central API"
    return f"install the {step.split(':', 1)[1]} collection"


@dataclass(frozen=True)
class Degraded:
    """The last failed attempt, and what is still to do."""
    first_failed_at: datetime
    last_attempt_at: datetime
    failures: int
    error_class: str
    detail: str
    next_attempt_at: datetime
    pending: tuple[str, ...]  # empty for an unreadable record: not known

    def waiting(self, now: datetime) -> bool:
        return now < self.next_attempt_at

    def to_json(self) -> dict[str, Any]:
        return {"first_failed_at": self.first_failed_at.isoformat(),
                "last_attempt_at": self.last_attempt_at.isoformat(),
                "failures": self.failures, "error_class": self.error_class,
                "detail": self.detail, "next_attempt_at": self.next_attempt_at.isoformat(),
                "pending": list(self.pending)}


def _clip(detail: str) -> str:
    """`detail` within DETAIL_LIMIT: it begins with the step's name, so it is the
    end, the cscli output, that is cut, and marked."""
    return detail if len(detail) <= DETAIL_LIMIT else detail[:DETAIL_LIMIT - 1] + "\u2026"


def failed(previous: Degraded | None, now: datetime, error_class: str, detail: str,
           pending: tuple[str, ...]) -> Degraded:
    """The record after an attempt at `now` failed with `pending` left to do."""
    failures = 1 if previous is None or previous.error_class == UNREADABLE \
        else previous.failures + 1
    first = now if previous is None else min(previous.first_failed_at, now)
    return Degraded(first, now, failures, error_class, _clip(detail),
                    now + backoff(failures), pending)


def _time(doc: dict[str, Any], key: str) -> datetime:
    value = doc.get(key)
    if not isinstance(value, str):
        raise RecordError(f"'{key}' is not a time")
    try:
        at = datetime.fromisoformat(value)
    except ValueError as e:
        raise RecordError(f"'{key}' is not a time: {e}") from e
    if at.tzinfo is None:
        raise RecordError(f"'{key}' has no time zone")
    return at


def parse(doc: dict[str, Any]) -> Degraded:
    """A record as written by `to_json`. Raises RecordError for anything else,
    a next attempt that is not its backoff after the last one included."""
    failures, error_class = doc.get("failures"), doc.get("error_class")
    pending, detail = doc.get("pending"), doc.get("detail")
    if type(failures) is not int or failures < 1:
        raise RecordError("'failures' is not a positive count")
    if error_class not in (RATE_LIMITED, NETWORK, ERROR):
        raise RecordError(f"'error_class' is not one of {RATE_LIMITED}, {NETWORK}, {ERROR}")
    if not isinstance(detail, str):
        raise RecordError("'detail' is not text")
    if (not isinstance(pending, list) or not pending
            or any(p not in STEPS for p in pending) or len(set(pending)) != len(pending)):
        raise RecordError(f"'pending' is not a list of steps from {', '.join(STEPS)}")
    state = Degraded(_time(doc, "first_failed_at"), _time(doc, "last_attempt_at"), failures,
                     error_class, _clip(detail), _time(doc, "next_attempt_at"),
                     tuple(sorted(pending, key=STEPS.index)))
    if state.next_attempt_at - state.last_attempt_at != backoff(failures):
        raise RecordError("'next_attempt_at' is not the backoff after 'last_attempt_at'")
    if state.first_failed_at > state.last_attempt_at:
        raise RecordError("'first_failed_at' is after 'last_attempt_at'")
    return state


def read(paths: BoxPaths) -> Degraded | None:
    """The record; None when there is none. A record that cannot be parsed
    reads as UNREADABLE, waiting LONGEST from its last change. Raises
    RecordError when upgrade-root/ cannot be trusted or the record's time
    cannot be read, PermissionError for a caller who is not root."""
    if not root_record.dir_ok(paths, create=False, what=WHAT):
        return None
    path = record_path(paths)
    try:
        doc = root_record.read_json(paths, path, WHAT)
        if not doc and not os.path.lexists(path):
            return None
        return parse(doc)
    except RecordError as e:
        try:
            changed = datetime.fromtimestamp(os.lstat(path).st_mtime, timezone.utc)
        except OSError as stat_error:
            raise RecordError(f"{path} cannot be read ({e}) and its time cannot be "
                              f"either ({stat_error})") from stat_error
        return Degraded(changed, changed, 1, UNREADABLE, f"{path}: {e}",
                        changed + LONGEST, ())


def reanchored(state: Degraded, now: datetime) -> Degraded | None:
    """`state` re-dated to wait LONGEST from `now` when it says its last
    attempt is in the future; None when it is not."""
    if state.last_attempt_at <= now + CLOCK_SKEW:
        return None
    failures = max(state.failures, len(BACKOFF))
    return Degraded(min(state.first_failed_at, now), now, failures, state.error_class,
                    state.detail, now + backoff(failures), state.pending)


def touch_unreadable(paths: BoxPaths, now: datetime) -> None:
    """Re-date an unreadable record dated in the future to `now` (its time is
    what the wait counts from)."""
    stamp = now.timestamp()
    os.utime(record_path(paths), (stamp, stamp), follow_symlinks=False)


def write(paths: BoxPaths, state: Degraded) -> None:
    root_record.write_json(paths, record_path(paths), state.to_json(), WHAT)


def clear(paths: BoxPaths) -> None:
    if root_record.dir_ok(paths, create=False, what=WHAT):
        unlink_nofollow(record_path(paths), missing_ok=True)


def _when(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _why(state: Degraded) -> str:
    if state.error_class == RATE_LIMITED:
        return ("CrowdSec's servers refused it (HTTP 403/429, what CrowdSec returns when "
                "rate limiting)")
    if state.error_class == NETWORK:
        return "CrowdSec's servers could not be reached"
    if state.error_class == UNREADABLE:
        return f"boxmunge's record of an earlier failure cannot be read ({state.detail})"
    return "the request to CrowdSec's servers failed"


def _effects(pending: tuple[str, ...]) -> str:
    notes = []
    if f"collection:{CADDY_COLLECTION}" in pending:
        notes.append(f" {CADDY_COLLECTION} is not installed yet, so Caddy's access lines may "
                     f"not reach CrowdSec's HTTP scenarios (the check below says whether they do).")
    if CAPI_REGISTER in pending:
        notes.append(" This box is not registered with CrowdSec's central API yet, so it "
                     "neither receives the community blocklist nor reports what it detects; it "
                     "still detects and bans from its own logs.")
    return "".join(notes)


def message(state: Degraded, now: datetime, *, attempted: bool) -> str:
    """The one notice a run prints: what happened, what is still to do, and
    when boxmunge asks again."""
    if attempted:
        head = f"CrowdSec: {_why(state)}: {state.detail.strip() or 'no output'}."
    else:
        head = (f"CrowdSec: waiting until {_when(state.next_attempt_at)} before asking "
                f"CrowdSec's servers again ({_why(state)} at {_when(state.last_attempt_at)}); "
                f"boxmunge's hub step did not contact them.")
    todo = ", ".join(describe(s) for s in state.pending) or "not known (the record is unreadable)"
    return (f"{head} Still to do: {todo}.{_effects(state.pending)} CrowdSec keeps protecting "
            f"this box with the rules already installed on it. boxmunge tries again the next "
            f"time install.sh runs (an install, a re-run of the installer, or an upgrade) at or "
            f"after {_when(state.next_attempt_at)}; calling CrowdSec's servers again while they "
            f"are refusing may make the block last longer (CrowdSec's own guidance).")
