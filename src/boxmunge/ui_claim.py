# SPDX-License-Identifier: Apache-2.0
"""The dashboard's 24-hour claim window.

`ui enable` on a box without a dashboard opens a window. A real passkey
sign-in to the gate (apid's login.complete) claims it, and the dashboard then
stays on. If nobody signs in before the deadline, root's five-minute health
tick switches it off: apid's gate service refuses sign-in and status screens
until `ui enable` opens a new window. Off is light: units, plugin, settings,
layouts, passkeys and grants are all kept.

The record is config/ui-claim.json, root's and 0644 so deploy's health can
show the deadline. No record means claimed: boxes enabled before the window
existed, and boxes that never enabled the UI, are never switched off.
"""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.state import StateError

WINDOW = timedelta(hours=24)
OPEN, CLAIMED, OFF = "open", "claimed", "off"
_FIELDS = {"version", "state", "opened", "deadline", "changed"}


def path(paths):
    return paths.config / "ui-claim.json"


def _owner():
    from boxmunge.api import root_state
    return root_state.OWNER, root_state.GROUP


def _now(now):
    return now if now is not None else datetime.now(timezone.utc)


def _stamp(value):
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_stamp(text):
    try:
        value = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        raise StateError(f"{text!r} is not a UTC time in the dashboard claim record") from None
    return value.replace(tzinfo=timezone.utc)


def shown(text):
    """A record's time as the owner reads it."""
    return parse_stamp(text).strftime("%Y-%m-%d %H:%M UTC")


def read(paths):
    """The record, or None when there is none (claimed). Raises StateError
    for a record that cannot be trusted or read."""
    file = path(paths)
    try:
        fd = open_regular_nofollow(file, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StateError(f"Cannot read {file}: {exc}. Inspect it as supervisor.") from exc
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if st.st_uid != _owner()[0] or stat.S_IMODE(st.st_mode) & 0o022:
            raise StateError(f"{file} must be root's and not group or world writable. "
                             "Inspect it as supervisor.")
        data = stream.read(4097)
    try:
        if len(data) > 4096:
            raise ValueError("too large")
        doc = json.loads(data)
        if (not isinstance(doc, dict) or set(doc) != _FIELDS or doc["version"] != 1
                or doc["state"] not in (OPEN, CLAIMED, OFF)):
            raise ValueError("unexpected fields or values")
    except (ValueError, UnicodeDecodeError) as exc:
        raise StateError(f"{file} is not a dashboard claim record ({exc}). Inspect it as supervisor.") from exc
    for key in ("opened", "deadline", "changed"):
        parse_stamp(doc[key])
    return doc


def _write(paths, doc):
    atomic_write_bytes(path(paths), (json.dumps(doc, sort_keys=True) + "\n").encode(),
                       mode=0o644, owner=_owner(), refuse_link=True)


def _lock(paths):
    from boxmunge.api import root_state
    return root_state.lock(root_state.path(paths, "ui-claim.lock"))


def open_window(paths, *, now=None):
    """Start a fresh window; the record it wrote."""
    now = _now(now)
    doc = {"version": 1, "state": OPEN, "opened": _stamp(now),
           "deadline": _stamp(now + WINDOW), "changed": _stamp(now)}
    with _lock(paths):
        _write(paths, doc)
    return doc


def claim(paths, *, now=None):
    """Record a successful passkey sign-in. The state afterwards: CLAIMED,
    or OFF when the window had already closed (the sign-in must be refused)."""
    if read(paths) is None:
        return CLAIMED
    with _lock(paths):
        doc = read(paths)
        if doc is None or doc["state"] != OPEN:
            return CLAIMED if doc is None else doc["state"]
        _write(paths, {**doc, "state": CLAIMED, "changed": _stamp(_now(now))})
        return CLAIMED


def is_off(paths):
    doc = read(paths)
    return doc is not None and doc["state"] == OFF


def expire(paths, *, now=None):
    """Root's tick: switch an unclaimed dashboard off once its deadline has
    passed. True when it did so now."""
    doc = read(paths)
    now = _now(now)
    if doc is None or doc["state"] != OPEN or now < parse_stamp(doc["deadline"]):
        return False
    with _lock(paths):
        doc = read(paths)
        if doc is None or doc["state"] != OPEN or now < parse_stamp(doc["deadline"]):
            return False
        _write(paths, {**doc, "state": OFF, "changed": _stamp(now)})
    _report_off(paths, doc)
    return True


def _report_off(paths, doc):
    from boxmunge.api.audit import AuditLog, audit_record
    from boxmunge.log import log_warning
    from boxmunge.notify import notify
    AuditLog(paths.audit_log, create=False).append(audit_record(
        "platform:health", "ui.claim_expired", "succeeded",
        params={"opened": doc["opened"], "deadline": doc["deadline"]}))
    text = off_text(paths, doc)
    log_warning("ui", text, paths)
    notify(paths, "boxmunge: dashboard switched off", text, component="ui", priority=1)


def _enable_command(paths):
    from boxmunge import ui_config
    try:
        host = ui_config.read(paths)["auth_host"]
    except (OSError, ValueError, StateError):
        host = "AUTH_HOST"
    return f"ui enable {host}"


def off_text(paths, doc):
    return (f"The dashboard was switched off at {shown(doc['changed'])} because nobody signed in "
            f"with a passkey within 24 hours of `ui enable` ({shown(doc['opened'])}). Its settings, "
            f"layouts, passkeys and grants are kept. To switch it on again, run "
            f"`{_enable_command(paths)}` over SSH and sign in within 24 hours.")


def open_text(doc):
    return (f"The dashboard switches off at {shown(doc['deadline'])} unless someone signs in to it "
            "with a passkey before then. After one passkey sign-in it stays on.")


def refusal(paths):
    return ("The dashboard is switched off: nobody signed in with a passkey within 24 hours of "
            f"`ui enable`. Run `{_enable_command(paths)}` over SSH to switch it on again.")
