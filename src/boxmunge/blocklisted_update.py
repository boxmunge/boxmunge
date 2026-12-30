# SPDX-License-Identifier: Apache-2.0
"""Releases auto-update skips because this box's blocklist lists them.

A version an upgrade failed with is blocklisted, so auto-update does not try
it again. A newer release supersedes it by itself; to retry it sooner, deploy
clears it (`upgrade --clear-blocklist`) once the cause is fixed. But the blocklist,
upgrade-state/blocklist.json, is deploy-writable, and a release skipped for
it is a security or non-breaking release the box goes without. So a skip is
never silent:

- each one is logged as a warning, saying whether an upgrade on this box
  blocklisted that version (root's record of it, in upgrade-root/:
  boxmunge.upgrade_state.recorded_blocklisting) or not;
- an alert goes out the first time a version is skipped, and again at most
  once every 24 hours while it is (when, root's record: upgrade-root/);
- state/blocklisted-update.json says what the last check skipped, for the
  ``platform-updates`` health check.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge.blocked_update import CLASS_WORD
from boxmunge.fileutil import atomic_write_bytes, atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.release_selection import newer
from boxmunge.safe_text import line
from boxmunge.upgrade_state import (
    UpgradeStateError, ensure_upgrade_root, recorded_blocklisting,
)

COMPONENT = "auto-update"
REMIND_AFTER = timedelta(hours=24)


class BlocklistedStateError(ValueError):
    """state/blocklisted-update.json is unreadable or not in the expected shape."""


def skip_text(version: str, cls: str, recorded: dict[str, Any] | None) -> str:
    """Why auto-update does not install ``version``, and what clears it."""
    if recorded is not None:
        why = (f"an upgrade to it failed on this box ({line(recorded['reason'], 200)}), so "
               f"it is on the box's blocklist")
    else:
        why = ("upgrade-state/blocklist.json lists it, but no failed upgrade on this box "
               "recorded blocklisting it (an entry from an older release's upgrade has no "
               "record either)")
    return (f"{CLASS_WORD[cls]} release {version} is not being installed: {why}. Auto-update "
            f"moves on by itself when a newer release is published (it checks every 4 hours). "
            f"To retry {version} now, once the cause is fixed, run `upgrade --clear-blocklist "
            f"{version}`, then `upgrade`, from the deploy shell")


def record_blocklisted(paths: BoxPaths, result: dict[str, Any],
                       *, now: datetime | None = None) -> None:
    """Record a discovery result: what it skipped for the blocklist, if
    anything, logged and alerted (see the module docstring)."""
    now = now or datetime.now(timezone.utc)
    skipped = None
    if result.get("action") == "blocklisted":
        version, cls = result["version"], result["class"]
        try:
            recorded = recorded_blocklisting(paths, version)
        except UpgradeStateError as e:
            log_error(COMPONENT, f"Cannot read root's blocklist record: {e}", paths)
            recorded = None
        message = skip_text(version, cls, recorded)
        skipped = {"version": version, "class": cls, "recorded": recorded is not None,
                   "message": message}
        print(f"WARNING: {message}")
        log_warning(COMPONENT, message, paths,
                    detail={"version": version, "class": cls, "recorded": recorded is not None})
        _alert(paths, f"{CLASS_WORD[cls]} release {version} is blocklisted on this box",
               version, message, now)
    atomic_write_text(paths.blocklisted_update_state, json.dumps(
        {"checked_at": now.isoformat(), "skipped": skipped}, indent=2) + "\n")


def _alert(paths: BoxPaths, title: str, version: str, message: str, now: datetime) -> None:
    last = _last_alert(paths)
    # A time later than now was stored by a wrong clock: the alert is due.
    if (last is not None and last["version"] == version
            and timedelta(0) <= now - last["at"] < REMIND_AFTER):
        log_operation(COMPONENT, f"Alert for blocklisted {version} already sent at "
                      f"{last['at'].isoformat()}", paths)
        return
    if not notify(paths, title, message, component=COMPONENT, priority=1):
        log_warning(COMPONENT, f"Alert not delivered ({title}); retrying on the next run", paths)
        return
    ensure_upgrade_root(paths)
    atomic_write_bytes(paths.blocklisted_alert, (json.dumps(
        {"version": version, "at": now.isoformat()}) + "\n").encode(),
        0o600, (os.geteuid(), os.getegid()), refuse_link=True)


def _last_alert(paths: BoxPaths) -> dict[str, Any] | None:
    """Root's record of the last alert sent, or None: none yet, or one that
    cannot be read (said in the log: an alert too many beats a skip nobody
    hears of)."""
    try:
        raw = read_text_nofollow_or_none(paths.blocklisted_alert)
        if raw is None:
            return None
        doc = json.loads(raw)
        at = datetime.fromisoformat(doc["at"])
        if not isinstance(doc["version"], str) or at.tzinfo is None:
            raise ValueError("its version is not text, or its time has no timezone")
    except (OSError, ValueError, KeyError, TypeError) as e:
        log_warning(COMPONENT, f"{paths.blocklisted_alert} is unreadable ({e}); "
                    f"alerting again", paths)
        return None
    return {"version": doc["version"], "at": at}


def blocklisted_warning(paths: BoxPaths, installed: str) -> str | None:
    """What the last check skipped for the blocklist, while that release is
    newer than ``installed``; else None. Raises BlocklistedStateError when
    the state file cannot be read."""
    path = paths.blocklisted_update_state
    try:
        raw = read_text_nofollow_or_none(path)
        state = json.loads(raw) if raw is not None else None
    except (OSError, ValueError) as e:
        raise BlocklistedStateError(f"{path}: unreadable: {e}") from e
    if state is None:
        return None
    if not isinstance(state, dict) or "skipped" not in state:
        raise BlocklistedStateError(f"{path}: expected a 'skipped' key")
    skipped = state["skipped"]
    if skipped is None:
        return None
    if not (isinstance(skipped, dict) and isinstance(skipped.get("version"), str)
            and isinstance(skipped.get("message"), str)):
        raise BlocklistedStateError(f"{path}: 'skipped' is not a skipped release")
    if not newer(skipped["version"], installed):
        return None
    return line(skipped["message"], 600)
