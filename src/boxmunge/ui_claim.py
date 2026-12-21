# SPDX-License-Identifier: Apache-2.0
"""The dashboard's 24-hour claim window.

`ui enable` on a box without a dashboard opens a window. A real passkey
sign-in to the gate (apid's login.complete) claims it, and the dashboard then
stays on. If nobody signs in before the deadline, root's five-minute health
tick switches it off: apid's gate service refuses every sign-in, session,
enrollment, approval and status screen until `ui enable` opens a new window.
Off is light: units, plugin, settings, layouts, passkeys and grants are kept.

The authoritative record is config/ui-state/ui-claim.json (root's, 0600, in
root's 0700 directory): the one place under config/ the gate's apid unit may
write, and one deploy cannot. Root (enable and the tick) publishes a 0644 copy
as config/ui-claim.json for deploy's health; it may lag a claim by one tick.
No record means claimed: boxes enabled before the window existed, and boxes
that never enabled the UI, are never switched off.
"""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.state import StateError

WINDOW = timedelta(hours=24)
OPEN, CLAIMED, OFF = "open", "claimed", "off"
NAME = "ui-claim.json"
# What a switch-off still has to report; retried by each tick until done.
NOTICES = ("audit", "alert")
_FIELDS = {"version", "state", "opened", "deadline", "changed", "pending"}


def published_path(paths):
    return paths.config / NAME


def _record_path(paths):
    return paths.config / "ui-state" / NAME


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


def _parse(data, file):
    try:
        if len(data) > 4096:
            raise ValueError("too large")
        doc = json.loads(data)
        if (not isinstance(doc, dict) or set(doc) != _FIELDS or doc["version"] != 1
                or doc["state"] not in (OPEN, CLAIMED, OFF) or not isinstance(doc["pending"], list)
                or not set(doc["pending"]) <= set(NOTICES)
                or (doc["pending"] and doc["state"] != OFF)):
            raise ValueError("unexpected fields or values")
    except (ValueError, UnicodeDecodeError) as exc:
        raise StateError(f"{file} is not a dashboard claim record ({exc}). Inspect it as supervisor.") from exc
    for key in ("opened", "deadline", "changed"):
        parse_stamp(doc[key])
    return doc


def read(paths):
    """The authoritative record, or None when there is none (claimed). Root's
    and apid's read; raises StateError for one that cannot be trusted."""
    from boxmunge.api import root_state
    file = _record_path(paths)
    if not os.path.isdir(file.parent):   # no UI state: never create it just to look
        return None
    text = root_state.read(file, limit=4096)
    return None if text is None else _parse(text.encode(), file)


def _published_bytes(paths):
    """The copy's raw bytes, or None; refuses one that is not root's or is
    group or world writable. Raises StateError."""
    file = published_path(paths)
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
        return stream.read(4097)


def read_published(paths):
    """Root's 0644 copy for deploy, or None. Raises StateError."""
    data = _published_bytes(paths)
    return None if data is None else _parse(data, published_path(paths))


def read_for_health(paths):
    """The authoritative record when this account may read it (root), else
    root's published copy (deploy)."""
    try:
        return read(paths)
    except PermissionError:
        return read_published(paths)


def _encode(doc):
    return json.dumps(doc, sort_keys=True) + "\n"


def _write(paths, doc):
    from boxmunge.api import root_state
    root_state.write(root_state.path(paths, NAME), _encode(doc))


def _lock(paths):
    from boxmunge.api import root_state
    return root_state.lock(root_state.path(paths, "ui-claim.lock"))


def publish(paths):
    """Root: mirror the authoritative record's bytes into deploy's 0644 copy,
    under the record's lock. The copy is compared as bytes, never parsed, so
    a damaged copy is replaced; one with a wrong owner or mode is refused.
    Call it without holding ui-claim.lock."""
    if read(paths) is None and _published_bytes(paths) is None:
        return   # nothing to mirror; never create ui-state just to look
    with _lock(paths):
        doc = read(paths)
        old = _published_bytes(paths)
        if doc is None:
            if old is not None:
                unlink_nofollow(published_path(paths), missing_ok=True)
            return
        new = _encode(doc).encode()
        if old != new:
            atomic_write_bytes(published_path(paths), new, mode=0o644, owner=_owner(), refuse_link=True)


def open_window(paths, *, now=None):
    """Start a fresh window; the record it wrote."""
    now = _now(now)
    doc = {"version": 1, "state": OPEN, "opened": _stamp(now), "deadline": _stamp(now + WINDOW),
           "changed": _stamp(now), "pending": []}
    with _lock(paths):
        _write(paths, doc)
    publish(paths)
    return doc


def claim(paths, *, now=None):
    """Record a successful passkey sign-in (apid). The state afterwards:
    CLAIMED, or OFF when the window had already closed (refuse the sign-in)."""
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
    passed, report it (retrying an unfinished report on later ticks), and
    publish deploy's copy. True when it switched off now."""
    doc = read(paths)
    now = _now(now)
    switched = False
    if doc is not None and doc["state"] == OPEN and now >= parse_stamp(doc["deadline"]):
        with _lock(paths):
            doc = read(paths)
            if doc is not None and doc["state"] == OPEN and now >= parse_stamp(doc["deadline"]):
                doc = {**doc, "state": OFF, "changed": _stamp(now), "pending": list(NOTICES)}
                _write(paths, doc)
                switched = True
    try:
        if doc is not None and doc["pending"]:
            _report_off(paths, doc)
    finally:
        # Deploy's copy follows the state change even when a report fails.
        publish(paths)
    return switched


def _done(paths, doc, step):
    with _lock(paths):
        current = read(paths)
        if current is not None and current["changed"] == doc["changed"] and step in current["pending"]:
            _write(paths, {**current, "pending": [s for s in current["pending"] if s != step]})


def _report_off(paths, doc):
    from boxmunge.api.audit import AuditLog, audit_record
    from boxmunge.log import log_warning
    text = off_text(paths, doc)
    if "audit" in doc["pending"]:
        AuditLog(paths.audit_log, create=False).append(audit_record(
            "platform:health", "ui.claim_expired", "succeeded",
            params={"opened": doc["opened"], "deadline": doc["deadline"]}))
        log_warning("ui", text, paths)
        _done(paths, doc, "audit")
    if "alert" in doc["pending"] and _alert(paths, "boxmunge: dashboard switched off", text):
        _done(paths, doc, "alert")


def _alert(paths, title, body):
    """Whether the alert is settled: delivered, or no alert channel is
    configured (the operational log and health carry it then)."""
    from boxmunge import notify
    from boxmunge.alert_channels import configured
    try:
        config = notify.load_config(paths)
    except notify.ConfigError:
        return False
    if not configured(config):
        return True
    return notify.notify(paths, title, body, component="ui", priority=1)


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


def screen_refusal():
    """Served to unauthenticated screens through the gate: it must not name the auth host."""
    return "The dashboard is switched off. The owner can switch it on again with `ui enable`."


def refusal(paths):
    return ("The dashboard is switched off: nobody signed in with a passkey within 24 hours of "
            f"`ui enable`. Run `{_enable_command(paths)}` over SSH to switch it on again.")
