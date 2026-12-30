# SPDX-License-Identifier: Apache-2.0
"""A newer release track, which only a manual upgrade reaches.

Once a breaking release (or a new major version) is out, every later release
lies past it, so auto-update on this box installs none of them. The track is
named by the newest breaking release, or by the major version
(release_selection.latest_track), never by a version number: not every X.Y.0
is breaking. It does not change as further ordinary releases come out on it;
the next breaking release opens another.

Moving on is the owner's decision, so the notice is quiet:

- one priority -1 alert when the track opens, then one at most every 30 days
  while the box stays behind it; new versions on it send nothing;
- an alert counts as sent only when a channel accepted it, so an undelivered
  one is retried on the next run.

A security release out of reach has its own, louder alert
(boxmunge.blocked_update). While the newest release is that one there is
nothing to announce here, but the track stays recorded, so the next ordinary
release does not announce it again.

State lives in ``state/platform-update-track.json`` (deploy-owned, written
atomically), a file no release before 0.14.1 reads. The ``platform-updates``
health check reads it, delivered or not.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta
from typing import Any

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.release_selection import VERSION_RE, newer, reason_problem, version_tuple

COMPONENT = "auto-update"
REMIND_AFTER = timedelta(days=30)
TITLE = "A newer release track needs a manual upgrade"
_STATE_KEYS = {"reason", "version", "exhausted", "notified_at"}


class TrackStateError(ValueError):
    """state/platform-update-track.json is unreadable or not in the expected shape."""


def notice_text(reason: dict[str, Any], version: str, *, exhausted: bool) -> str:
    """The notice. ``exhausted``: the box can reach no newer release by itself."""
    if "major" in reason:
        track, border = f"is major version {reason['major']}", "major version"
    else:
        track = f"starts with the breaking release {reason['breaking_release']}"
        border = "breaking release"
    opening = ("This box's release track has no newer release it can install by itself. "
               if exhausted else "A newer release track is out. ")
    return (f"{opening}The newest track {track} (newest release: {version}). Automatic updates "
            f"never cross a {border}, so moving to it is a manual upgrade: ask your agent to "
            f"run `upgrade-howto`")


def read_track(paths: BoxPaths) -> dict[str, Any] | None:
    """The newer track last seen, or None if there was none.

    ``version`` is its newest release to announce (None while that release is
    withdrawn or has its own alert), ``notified_at`` the last delivered
    notice (None before the first).
    """
    path = paths.platform_update_track
    try:
        raw = read_text_nofollow_or_none(path)
        if raw is None:
            return None
        state = json.loads(raw)
    except (OSError, ValueError, RecursionError) as e:  # ValueError: a number too long too
        raise TrackStateError(f"{path}: unreadable: {e}") from e
    if not isinstance(state, dict) or set(state) != _STATE_KEYS:
        raise TrackStateError(f"{path}: expected keys {sorted(_STATE_KEYS)}")
    problem = reason_problem(state["reason"])
    if problem is not None:
        raise TrackStateError(f"{path}: 'reason' {problem}")
    version = state["version"]
    if version is not None and not (isinstance(version, str) and VERSION_RE.fullmatch(version)):
        raise TrackStateError(f"{path}: 'version' is not X.Y.Z")
    if not isinstance(state["exhausted"], bool):
        raise TrackStateError(f"{path}: 'exhausted' is not true or false")
    if state["notified_at"] is not None:
        try:
            at = datetime.fromisoformat(state["notified_at"])
        except (TypeError, ValueError) as e:
            raise TrackStateError(f"{path}: 'notified_at' is not a timestamp: {e}") from e
        if at.tzinfo is None:
            raise TrackStateError(f"{path}: 'notified_at' has no timezone")
    return state


def health_notice(state: dict[str, Any], installed: str) -> str | None:
    """The recorded track's notice, or None once ``installed`` is on it."""
    reason, version = state["reason"], state["version"]
    if version is None:
        return None
    if "major" in reason:
        mine = version_tuple(installed)
        ahead = mine is not None and reason["major"] > mine[0]
    else:
        ahead = newer(reason["breaking_release"], installed)
    return notice_text(reason, version, exhausted=state["exhausted"]) if ahead else None


def _previous(paths: BoxPaths) -> dict[str, Any] | None:
    try:
        return read_track(paths)
    except TrackStateError as e:
        print(f"ERROR: {e}; replacing it", file=sys.stderr)
        log_error(COMPONENT, f"Release-track state {e}; replacing it", paths)
        return None


def _due(notified_at: str | None, now: datetime) -> bool:
    if notified_at is None:
        return True
    at = datetime.fromisoformat(notified_at)
    # Later than now: the clock was wrong when it was stored.
    return at > now or now - at >= REMIND_AFTER


def record_track(paths: BoxPaths, track: dict[str, Any], manual: dict[str, Any] | None,
                 now: datetime) -> str | None:
    """Record ``track``, announcing it if a notice is due. Returns when it was
    last announced, or None if it never was. ``manual`` is the release to
    name, or None when there is nothing to announce now."""
    reason, exhausted = track["reason"], track["exhausted"]
    previous = _previous(paths)
    notified_at = (previous["notified_at"]
                   if previous is not None and previous["reason"] == reason else None)

    def write() -> None:
        atomic_write_text(paths.platform_update_track, json.dumps(
            {"reason": reason, "version": manual["version"] if manual else None,
             "exhausted": exhausted, "notified_at": notified_at}, indent=2) + "\n")

    # Written before sending too: a notice that cannot be recorded would go
    # out again on every run.
    write()
    if manual is not None and _due(notified_at, now):
        message = notice_text(reason, manual["version"], exhausted=exhausted)
        print(f"NOTE: {message}")
        if notify(paths, TITLE, f"{message}\n{manual['url']}", component=COMPONENT, priority=-1):
            notified_at = now.isoformat()
            write()
            log_operation(COMPONENT, f"Alert sent: {message}", paths,
                          detail={"version": manual["version"], "track": reason})
        else:
            log_warning(COMPONENT, f"Alert not delivered ({message}); retrying on the next run",
                        paths)
    return notified_at
