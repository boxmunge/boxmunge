# SPDX-License-Identifier: Apache-2.0
"""systemd's state of each scheduled job's timer and service (root's tick).

One `systemctl show --timestamp=unix -p ... -- <timers and services>`,
explicit properties only, at most TIMEOUT seconds, run with TZ=UTC and
LC_ALL=C. `--timestamp=unix` applies only to the *Timestamp properties
(`@<unix seconds>`); a timer's NextElapseUSecRealtime and LastTriggerUSec
still print as `Tue 2026-12-22 02:01:08 UTC` (verified on Debian 13), hence
the fixed zone and locale. An unset time prints empty (or `n/a`). A unit
systemd does not know still gets a block, with LoadState=not-found.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from boxmunge import root_records
from boxmunge.scheduled_jobs import JOBS, RESULTS, Job
from boxmunge.traffic_shield import UNEXPECTED

TIMEOUT = 10
MAX_BYTES = 256 << 10
PROPERTIES = ("Id", "LoadState", "ActiveState", "Result", "ExecMainStatus",
              "InactiveExitTimestamp", "InactiveEnterTimestamp",
              "NextElapseUSecRealtime", "LastTriggerUSec")
_UNIX = re.compile(r"@([0-9]{1,12})")
_RUNNING = frozenset({"activating", "active", "deactivating", "reloading", "refreshing"})
_WAITING = frozenset({"active", "activating", "reloading"})

Units = dict[str, dict[str, str]]


def read(jobs: tuple[Job, ...] = JOBS) -> Units:
    """Each unit's properties, by unit name. Raises root_records.SourceError."""
    units = [u for job in jobs for u in (job.timer, job.service)]
    text = root_records.run("systemctl", ["show", "--timestamp=unix", "-p", ",".join(PROPERTIES),
                                          "--", *units], timeout=TIMEOUT, max_bytes=MAX_BYTES,
                            env={"TZ": "UTC", "LC_ALL": "C"})
    try:
        found = parse(text)
    except ValueError as e:
        raise root_records.SourceError(UNEXPECTED, f"systemctl show: {e}") from e
    missing = sorted(set(units) - set(found))
    if missing:
        raise root_records.SourceError(UNEXPECTED, f"systemctl show printed no block for {missing}")
    return found


def parse(text: str) -> Units:
    """`systemctl show` output (blocks of KEY=VALUE lines, a blank line
    between units) by Id. ValueError for a line that is not KEY=VALUE, a
    block without an Id, or an Id twice."""
    units: Units = {}
    for block in re.split(r"\n\s*\n", text.strip()):
        if not block.strip():
            continue
        props: dict[str, str] = {}
        for line in block.splitlines():
            key, eq, value = line.partition("=")
            if not eq or not key or key in props:
                raise ValueError(f"not a KEY=VALUE line: {line[:80]!r}")
            props[key] = value
        name = props.get("Id")
        if not name:
            raise ValueError("a block without an Id")
        if name in units:
            raise ValueError(f"{name} twice")
        units[name] = props
    return units


def when(value: str) -> str | None:
    """`@<seconds>` as an ISO time; None for unset. ValueError otherwise."""
    if value in ("", "n/a", "@0", "0"):
        return None
    match = _UNIX.fullmatch(value)
    if match is None:
        raise ValueError(f"not a unix timestamp: {value[:40]!r}")
    return datetime.fromtimestamp(int(match.group(1)), timezone.utc).isoformat()


USEC_FORMAT = "%a %Y-%m-%d %H:%M:%S UTC"


def usec(value: str) -> str | None:
    """A timer's USec time (`Tue 2026-12-22 02:01:08 UTC`, under TZ=UTC and
    LC_ALL=C) as an ISO time; None for unset. ValueError otherwise."""
    if value in ("", "n/a"):
        return None
    return datetime.strptime(value, USEC_FORMAT).replace(tzinfo=timezone.utc).isoformat()


def job_state(job: Job, units: Units) -> dict[str, Any] | None:
    """One job's entry in the record; None for an OS job whose timer is not
    installed. ValueError for a time systemd printed in another form."""
    timer, service = units[job.timer], units[job.service]
    entry: dict[str, Any] = {"unit": job.service, "label": job.label, "kind": job.kind,
                             "state": "missing", "started_at": None, "last": None,
                             "last_trigger_at": None, "next_at": None}
    if timer.get("LoadState") != "loaded":
        return entry if job.kind == "boxmunge" else None
    entry["last_trigger_at"] = usec(timer.get("LastTriggerUSec", ""))
    entry["next_at"] = usec(timer.get("NextElapseUSecRealtime", ""))
    began = when(service.get("InactiveExitTimestamp", ""))
    if service.get("ActiveState") in _RUNNING:
        entry.update(state="running", started_at=began)
        return entry
    entry["state"] = "scheduled" if timer.get("ActiveState") in _WAITING else "off"
    if began is not None:
        result = service.get("Result", "").replace("-", "_")
        status = service.get("ExecMainStatus", "")
        entry["last"] = {"started_at": began, "ended_at": when(service.get("InactiveEnterTimestamp", "")),
                         "ok": result == "success" and service.get("ActiveState") != "failed",
                         "result": result if result in RESULTS else "other",
                         "exit_status": int(status) if status.isdigit() else None}
    return entry
