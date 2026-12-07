# SPDX-License-Identifier: Apache-2.0
"""What the `hold` command prints: holds, and how near a held source is to
a size or count cap (a hold never lifts one, so the oldest lines still go
when the cap is reached).

Measured: boxmunge.log's archives (90 by count, log_rotation) and auditd's
rotated logs (num_logs, auditd.conf). The journal (journald's size caps),
CrowdSec (max_items, its own size rotation) and the json-file logs (dockerd's
size rotation) are not measured here and say so.
fail2ban's logrotate and CrowdSec's own log backups still delete by age
(model.PARTLY): said as a warning.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from boxmunge.holds.model import (
    NOT_ENFORCED_NOTE, NOT_ENFORCED_YET, PARTLY, Hold, who_label,
)
from boxmunge.log_bounds import auditd, files
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.log_rotation import ARCHIVE_DAYS, _archives
from boxmunge.paths import BoxPaths

NEAR = 0.8          # a cap 80% used is near
_NOT_MEASURED = {
    "journal": "journald's size caps (10% of the file system, at most 4 GiB, by default)",
    "crowdsec": "CrowdSec's max_items count cap and its own size rotation of its logs",
    "containers": "dockerd's size rotation of each container's log (max-size x max-file; "
                  "5 x 50 MB by default)",
    "caddy": "dockerd's size rotation of Caddy's log (5 x 50 MB)",
}


def age_days(hold: Hold, now: datetime) -> int:
    return max((now - hold.started_at).days, 0)


def line(hold: Hold, now: datetime) -> str:
    renew = ("OVERDUE: renew or end it" if hold.overdue(now)
             else f"renew by {hold.renew_by():%Y-%m-%d}")
    return (f"{hold.id}  {hold.scope}  since {hold.started_at:%Y-%m-%d} "
            f"({age_days(hold, now)} d)  {renew}  keeps {', '.join(hold.sources)}  "
            f"by {who_label(hold.who)}")


def summary_line(paths: BoxPaths, now: datetime) -> str:
    """The `retention` view's holds line (root only): ids, scopes and dates,
    never reasons. An unreadable record says so: nothing is pruned then."""
    from boxmunge.holds import store
    try:
        open_ = [h for h in store.load(paths) if h.open]
    except (store.HoldStateError, OSError) as e:
        return (f"holds: the holds record cannot be read ({e}); the log retention run "
                f"prunes nothing until it can (sudo boxmunge-server hold list)")
    if not open_:
        return "holds: none open"
    parts = []
    for h in open_:
        note = (f"; {', '.join(unenforced(h))}: {NOT_ENFORCED_NOTE}" if unenforced(h) else "")
        parts.append(f"{h.id} ({h.scope}, keeps {', '.join(h.sources)}, since "
                     f"{h.started_at:%Y-%m-%d}, "
                     f"{'OVERDUE' if h.overdue(now) else f'renew by {h.renew_by():%Y-%m-%d}'}"
                     f"{note})")
    return f"holds: {len(open_)} open: " + "; ".join(parts)


def unenforced(hold: Hold) -> list[str]:
    return sorted(NOT_ENFORCED_YET & set(hold.sources))


def print_holds(holds: tuple[Hold, ...], now: datetime) -> None:
    open_ = [h for h in holds if h.open]
    if not open_:
        print("No preservation hold is open.")
    else:
        print(f"Open preservation holds ({len(open_)}):")
        for hold in open_:
            print(f"  {line(hold, now)}")
            print(f"    reason: {hold.reason}")
            if unenforced(hold):
                print(f"    {', '.join(unenforced(hold))}: {NOT_ENFORCED_NOTE}")
            for source in hold.sources:
                if source in PARTLY:
                    print(f"    {source}, partly: {PARTLY[source]}")
    ended = len(holds) - len(open_)
    if ended:
        print(f"Ended holds: {ended} (`sudo boxmunge-server hold list --json` lists them).")


def as_json(holds: tuple[Hold, ...], now: datetime) -> dict[str, Any]:
    return {"holds": [{**{k: v for k, v in h.to_doc().items() if k != "salt"}, "open": h.open, "renew_by": h.renew_by().isoformat(),
                       "overdue": h.overdue(now), "not_enforced_yet": unenforced(h),
                       "partly": {s: PARTLY[s] for s in h.sources if s in PARTLY}}
                      for h in holds],
            "not_enforced_yet_note": NOT_ENFORCED_NOTE}


def cap_lines(paths: BoxPaths, sources: tuple[str, ...],
              layout: Layout | None = None) -> list[str]:
    """For each held box source, how much of its size or count cap is used."""
    layout = layout or Layout.box()
    out = []
    for source in sources:
        if source == "boxlogs":
            out.append(_boxlogs(paths))
        elif source == "audit":
            out.append(_audit(layout))
        elif source in _NOT_MEASURED:
            out.append(f"{source}: not measured; {_NOT_MEASURED[source]} still apply")
        if source in PARTLY:
            out.append(f"WARNING: {source}: {PARTLY[source]}")
    return out


def _verdict(source: str, used: int, cap: int, what: str) -> str:
    near = used >= NEAR * cap
    head = "WARNING: " if near else ""
    tail = (": near the cap, so the oldest will still be removed by count soon; copy them "
            "now if they matter" if near else "")
    return f"{head}{source}: {used} of {cap} {what}{tail}"


def _boxlogs(paths: BoxPaths) -> str:
    try:
        used = len(_archives(paths.log_file))
    except OSError as e:
        return f"boxlogs: not measured ({e})"
    return _verdict("boxlogs", used, ARCHIVE_DAYS, "daily archives of boxmunge.log")


def _audit(layout: Layout) -> str:
    try:
        text = files.read_config(layout.auditd_conf)
        if text is None:
            return "audit: auditd is not installed"
        active = layout.at(auditd.log_file(text))
        num_logs = int(auditd.num_logs(text))
        fd = files.open_dir(active.parent)
        if fd is None:
            return f"audit: not measured ({active.parent} does not exist)"
        try:
            used = sum(1 for name in files.entries(fd)
                       if name.startswith(active.name + ".")
                       and name[len(active.name) + 1:].isdigit())
        finally:
            os.close(fd)
    except (BoundsError, OSError, ValueError) as e:
        return f"audit: not measured ({e})"
    return _verdict("audit", used, max(num_logs - 1, 1),
                    "rotated audit logs that auditd keeps (num_logs)")
