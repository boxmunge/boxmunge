# SPDX-License-Identifier: Apache-2.0
"""Preservation holds in a retention run: what a held source keeps.

Each bounded source belongs to one hold source (HOLD_SOURCE). While an open
hold keeps it, the run removes none of its files, by age or by --purge-now,
and does not rotate or blank it to prune it (hold_back): each such file is
listed as held, with the hold's id. A project hold keeps part of the
json-file logs (docker_json). Its configuration is rendered so that the
service itself does not delete by age either (journald.render drops
MaxRetentionSec, crowdsec_db overrides the flush age, auditd keeps any change
that would keep fewer logs out). Size caps are not touched: journald's size
limits, auditd's num_logs x max_log_file, CrowdSec's own size rotation,
boxmunge.log's 90 archives and dockerd's json-file rotation go on as before.
Two services' own rotations still delete by age and are not changed for a
hold (holds.model.PARTLY): Debian's logrotate of fail2ban's log (4 weekly
files) and CrowdSec's pruning of its own log backups.
"""
from __future__ import annotations

from datetime import datetime, timezone

from boxmunge.holds.api import HoldSet
from boxmunge.log_bounds import auditd, boxmunge_logs, crowdsec_db, docker_json, journald
from boxmunge.log_bounds.plan import Held, Remove, Rotate, Scrub, SourcePlan

# Bounded source (SourcePlan.source) -> the hold source that keeps it.
HOLD_SOURCE = {
    journald.SOURCE: "journal",
    crowdsec_db.SOURCE: "crowdsec",
    "crowdsec logs": "crowdsec",
    "fail2ban log": "fail2ban",
    auditd.SOURCE: "audit",
    boxmunge_logs.SOURCE: "boxlogs",
    docker_json.CADDY_SOURCE: "caddy",
    docker_json.CONTAINERS_SOURCE: "containers",
}


def holding(holds: HoldSet, source: str) -> tuple[str, ...]:
    """The ids of the open holds that keep the bounded `source`."""
    return tuple(h.id for h in holds.holding(HOLD_SOURCE[source]))


def hold_back(plan: SourcePlan, hold_ids: tuple[str, ...]) -> None:
    """Take every removal and rotation out of a held source's plan: each file
    they concern is listed as held instead. Its configuration changes stay
    (rendered for the hold by the source itself)."""
    plan.hold_ids = hold_ids
    if not hold_ids:
        return
    actions = []
    for action in plan.actions:
        if isinstance(action, Remove):
            plan.held.append(Held(action.where, action.name, action.first, action.last,
                                  hold_ids))
        elif isinstance(action, Scrub) and action.first is None:
            plan.notes.append(f"not finished while held: a half-blanked line in "
                              f"{action.where / action.name}")
        elif isinstance(action, Scrub):
            plan.held.append(Held(action.where, action.name, action.first, action.last,
                                  hold_ids))
        elif isinstance(action, Rotate):
            plan.notes.append(f"not rotated while held: {action.what}")
        else:
            actions.append(action)
    plan.actions = actions
    for kept in plan.kept:
        plan.held.append(Held(kept.where, kept.active or kept.name, kept.first, kept.last,
                              hold_ids))
    plan.kept = []


def _day(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d")


def describe_held(held: Held, reasons: dict[str, str] | None = None) -> str:
    """One held file. With `reasons` (id -> reason: the operator's own
    terminal only, never a log), each hold's reason follows its id."""
    by = "; ".join(f"{i} {reasons[i]}" if reasons and i in reasons else i
                   for i in held.hold_ids)
    return (f"held: {held.where / held.name} (lines from {_day(held.first)} to "
            f"{_day(held.last)}) kept by hold {by}")
