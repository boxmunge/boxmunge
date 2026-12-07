# SPDX-License-Identifier: Apache-2.0
"""Health check: open preservation holds, and holds 90 days past renewal.

Warns, never errors (an error from a new check makes an upgrade's probation
roll back, see host_config): while any hold is open, naming each id and age
(never its reason or project, which may concern a project's owner), and
louder for a hold not renewed in 90 days or a holds record that cannot be
read (the log retention run then prunes nothing). The record is root's: run
as deploy, the check is skipped (run_guarded turns the PermissionError into
a skip).

check-all, run by root's health timer, calls alert_retention_holds: one
Pushover alert a day per hold past 90 days, and per unreadable record, kept
in root's upgrade-root/hold-alerts.json. One not delivered is tried again
at the next tick.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge import root_record
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.holds import store
from boxmunge.holds.model import Hold
from boxmunge.notify import notify

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "retention-holds"
ALERT_INTERVAL = timedelta(hours=24)
UNREADABLE = "unreadable"
_RENEW = "sudo boxmunge-server hold renew {id}"
_END = "sudo boxmunge-server hold end {id}"


def _age(hold: Hold, now: datetime) -> str:
    return f"{max((now - hold.started_at).days, 0)} d"


def check_retention_holds(paths: BoxPaths, *, now: datetime | None = None) -> HealthCheck:
    now = now or datetime.now(timezone.utc)
    try:
        holds = [h for h in store.load(paths) if h.open]
    except store.HoldStateError as e:
        return HealthCheck(NAME, "warn", f"the preservation holds record cannot be read ({e}); "
                                         f"the log retention run prunes nothing until it can. "
                                         f"`sudo boxmunge-server hold list` shows the problem")
    if not holds:
        return HealthCheck(NAME, "ok", "no preservation hold is open")
    overdue = [h for h in holds if h.overdue(now)]
    parts = [f"{h.id} ({'box' if h.project is None else 'project'}, open {_age(h, now)}"
             + (", NOT RENEWED IN 90 DAYS" if h in overdue else "") + ")" for h in holds]
    detail = f"{len(holds)} preservation hold(s) open: {', '.join(parts)}"
    if overdue:
        detail += (". A hold not renewed in 90 days is still in force: renew it if it is "
                   "still needed, or end it: "
                   + "; ".join(f"{_RENEW.format(id=h.id)} or {_END.format(id=h.id)}"
                               for h in overdue))
    return HealthCheck(NAME, "warn", detail + ". `sudo boxmunge-server hold list` shows them")


def _message(hold: Hold, now: datetime) -> str:
    since = hold.renewed_at or hold.started_at
    return (f"Preservation hold {hold.id} ({'box-wide' if hold.project is None else 'one project'}, "
            f"keeps {', '.join(hold.sources)}) has been open {_age(hold, now)} and was last "
            f"started or renewed on {since:%Y-%m-%d}, over 90 days ago. While it is open it stops "
            f"boxmunge's age-based pruning of what it covers (`sudo boxmunge-server hold "
            f"list` names any source not enforced yet). If it is still needed, renew it: {_RENEW.format(id=hold.id)}. If not, end it: "
            f"{_END.format(id=hold.id)}. This alert repeats daily until one is done.")


def alert_retention_holds(paths: BoxPaths, *, now: datetime | None = None) -> HealthCheck:
    """Run the check; alert each hold past 90 days, and an unreadable record,
    at most once a day each (priority 0: a reminder, nothing is down)."""
    now = now or datetime.now(timezone.utc)
    check = check_retention_holds(paths, now=now)
    if check.status == "ok":
        return check
    try:
        due = [(h.id, "A preservation hold needs renewing or ending", _message(h, now))
               for h in store.load(paths) if h.overdue(now)]
    except store.HoldStateError:
        due = [(UNREADABLE, "The preservation holds record cannot be read",
                f"{check.detail}. Until it is fixed, boxmunge deletes no log by age.")]
    if not due:
        return check
    sent = _sent(paths, now)
    changed = False
    for key, title, message in due:
        last = sent.get(key)
        if last is not None and timedelta(0) <= now - last < ALERT_INTERVAL:
            continue
        if notify(paths, title, message, component="health", priority=0):
            sent[key] = now
            changed = True
    keys = {key for key, _t, _m in due}
    if changed or set(sent) - keys:      # forget holds renewed or ended since
        root_record.write_json(paths, _path(paths),
                               {k: v.isoformat() for k, v in sent.items() if k in keys}, WHAT)
    return check


WHAT = "the preservation hold alerts record"


def _path(paths: BoxPaths):
    return paths.upgrade_root / "hold-alerts.json"


def _sent(paths: BoxPaths, now: datetime) -> dict[str, datetime]:
    """{hold id or UNREADABLE: when last alerted}. Unusable entries count for
    nothing (an alert may repeat; it is never silenced)."""
    try:
        doc = root_record.read_json(paths, _path(paths), WHAT)
    except root_record.RecordError:
        return {}
    out = {}
    for key, value in doc.items():
        try:
            when = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            continue
        if when.tzinfo is not None and when <= now:
            out[key] = when
    return out
