# SPDX-License-Identifier: Apache-2.0
"""Root's health record: what the root-only health checks found, for deploy.

`health` run as deploy (the owner's agent over SSH) cannot run the checks
that read root's files or ask root-only tools (sshd -T, nft, fail2ban,
cscli, the hold store, the signing key...). Root's five-minute health tick
(check-all) runs those checks, ROOT_CHECKS, and writes what they found
here; deploy's `health` and `doctor` show it with its age, so nothing on
the happy path needs sudo to see the whole box.

Where: state/root-health.json (paths.root_health), root:deploy 0640. deploy can read state/
(health's own state/health is there); root's trees (config/, upgrade-root/)
are closed to it, and opening one would take a sudo rule. deploy can write
state/, so it could remove or rename the file, but not make one: the
reader trusts only a regular, singly linked file owned by root that group
and other cannot write. A file removed, or an old copy renamed back, shows
as a missing or stale record (one WARN), never as current data. What it
cannot stop: deploy renaming the current file aside and back within the
15 minutes a record stays fresh shows root's results from up to 15 minutes
ago. A boot id or counter would not help, since deploy could replay any
second file the same way; the age shown says how old the results are.

What: per check its name, status and detail (one line: the reason and its
remedy, as health prints them), and when root wrote it. Every detail is
scrubbed first (root_health_scrub): secret-shaped text and this box's own
secret values (host secrets.env, rclone.conf, credential keys in
boxmunge.yml) never reach the file, whichever check read them.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.root_health_scrub import scrub, secret_values

VERSION = 1
NAME = "root-health-record"
STALE_AFTER = timedelta(minutes=15)
FUTURE_SLACK = timedelta(minutes=1)
TRUSTED_UID = 0   # tests point it at their own uid
_READ_LIMIT = 256 * 1024

# The checks that need root for some or all of their verdict: as deploy they
# skip (a PermissionError, or an explicit "needs root") or see only part of
# what root sees. Root's tick runs these, and only these. apid's worker runs
# as root but sandboxed (systemd/boxmunge-apid-worker.service: read-only
# outside state/, logs/ and config/ui-state, three capabilities, no netlink),
# where a check that takes its root branch misreports, so the live-state
# collector shows root's record for every check here instead of running it.
# A check that branches on being root, or runs a root-only tool, belongs
# here (tests/test_root_checks_guard.py fails otherwise). audit-log is one:
# as root it gives back a logs/ left closed, which locks upgrade-root/.
ROOT_CHECKS = frozenset({
    "age-key", "aide", "app-admin", "appearance", "audit-log", "backup-signing",
    "caddy-ingress", "crowdsec-bouncer", "crowdsec-firewall", "crowdsec-online", "dashboard-version",
    "deploy-keys", "disk-space", "docker-patching", "docker-userns", "fail2ban", "gate", "identity",
    "offsite-retention",
    "overlay-regen", "platform-files", "plugin-runner", "retention-bounds",
    "retention-holds", "sshd-deploy-env", "sshd-hardening", "ufw", "ui-walls",
})

_SEVERITY = {"skip": -1, "ok": 0, "warn": 1, "error": 2}


class RecordUnusable(Exception):
    """The record is there but cannot be trusted or read."""


@dataclass(frozen=True)
class Record:
    written_at: datetime
    checks: dict[str, HealthCheck]


# --- writing (root's tick) -------------------------------------------------

def write_record(paths: BoxPaths, checks: list[HealthCheck], *,
                 now: datetime | None = None) -> None:
    """Write root's record of `checks`, scrubbed. Raises when a secret source
    cannot be read: a record that might leak one is never written."""
    secrets = secret_values(paths)
    doc = {
        "version": VERSION,
        "written_at": (now or datetime.now(timezone.utc)).isoformat(),
        "checks": [{"name": c.name, "status": c.status, "detail": scrub(c.detail, secrets)}
                   for c in checks if c.name in ROOT_CHECKS],
    }
    group = os.lstat(paths.state).st_gid   # state/ is deploy's; atomic_write refuses a link
    atomic_write_bytes(paths.root_health, (json.dumps(doc, indent=1) + "\n").encode(),
                       mode=0o640, owner=(os.geteuid(), group))




# --- reading (deploy's health and doctor) -----------------------------------

def read_record(paths: BoxPaths, now: datetime | None = None) -> Record | None:
    """Root's record; None when there is none. Raises RecordUnusable for one
    deploy could have made or changed, or that does not parse."""
    path = paths.root_health
    data = read_trusted(path, _READ_LIMIT)
    if data is None:
        return None
    try:
        doc = json.loads(data)
        if doc["version"] != VERSION:
            raise ValueError(f"version {doc['version']!r}, not {VERSION}")
        written = datetime.fromisoformat(doc["written_at"])
        if written.tzinfo is None:
            raise ValueError("written_at has no time zone")
        checks = _checks(doc["checks"])
    except (ValueError, KeyError, TypeError) as e:
        raise RecordUnusable(f"{path} does not parse ({type(e).__name__}: {e})") from e
    if written - (now or datetime.now(timezone.utc)) > FUTURE_SLACK:
        raise RecordUnusable(f"{path} is dated {written.isoformat()}, in the future")
    return Record(written, checks)


def read_trusted(path: Path, limit: int) -> bytes | None:
    """At most `limit` bytes of a record root keeps in deploy's state/; None
    when there is none. Raises RecordUnusable unless it is a regular, singly
    linked file owned by root that group and other cannot write."""
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise RecordUnusable(f"cannot read {path}: {e}") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if st.st_uid != TRUSTED_UID or stat.S_IMODE(st.st_mode) & 0o022:
            raise RecordUnusable(f"{path} is not root's alone (owner uid {st.st_uid}, mode "
                                 f"{stat.S_IMODE(st.st_mode):04o}), so it is not trusted")
        return f.read(limit + 1)[:limit]


def _checks(entries: object) -> dict[str, HealthCheck]:
    """The record's checks; ValueError for anything but a list of entries
    with a str name and detail, a known status and no name twice."""
    if not isinstance(entries, list):
        raise ValueError("checks is not a list")
    checks: dict[str, HealthCheck] = {}
    for e in entries:
        if not isinstance(e, dict) or set(e) != {"name", "status", "detail"}:
            raise ValueError("a check entry is not {name, status, detail}")
        name, status, detail = e["name"], e["status"], e["detail"]
        if not isinstance(name, str) or not isinstance(detail, str):
            raise ValueError("a check's name or detail is not text")
        if status not in _SEVERITY:
            raise ValueError(f"check {name!r} has unknown status {status!r}")
        if name in checks:
            raise ValueError(f"check {name!r} appears twice")
        checks[name] = HealthCheck(name, status, detail)
    return checks


def age_text(age: timedelta) -> str:
    minutes = max(int(age.total_seconds() // 60), 0)
    if minutes < 1:
        return "under a minute ago"
    if minutes < 120:
        return f"{minutes} min ago"
    return f"{minutes // 60} h {minutes % 60} min ago"


def problem(paths: BoxPaths, now: datetime | None = None) -> tuple[Record | None, HealthCheck | None]:
    """(the record when it is fresh, else None; the one WARN that says why
    it is not used, else None)."""
    now = now or datetime.now(timezone.utc)
    timer = ("root's health timer (boxmunge-health.timer, every 5 minutes) writes it; the "
             "root-only checks below are not shown until it does")
    try:
        record = read_record(paths, now)
    except (RecordUnusable, PermissionError) as e:
        return None, HealthCheck(NAME, "warn", f"root's health record cannot be used: {e}; {timer}")
    if record is None:
        return None, HealthCheck(NAME, "warn", f"there is no root health record yet: {timer}")
    age = now - record.written_at
    if age > STALE_AFTER:
        return None, HealthCheck(
            NAME, "warn", f"root's health record was written {age_text(age)}: the root health "
            f"timer is not running, or its record write fails (the operational log, check-all, "
            f"says which). Its old results are not shown; {timer}")
    return record, None


def from_root(check: HealthCheck, record: Record, now: datetime) -> HealthCheck:
    """`check` as root's record has it, its age appended."""
    return HealthCheck(check.name, check.status,
                       f"{check.detail} (root's check, {age_text(now - record.written_at)})")


def merge(live: list[HealthCheck], paths: BoxPaths,
          now: datetime | None = None) -> list[HealthCheck]:
    """deploy's live results, with root's for each root check it skipped or
    that root found worse; or the live results and one WARN when the record
    is missing, stale or untrusted."""
    return [check for check, _ in merge_sourced(live, paths, now)]


def merge_sourced(live: list[HealthCheck], paths: BoxPaths,
                  now: datetime | None = None) -> list[tuple[HealthCheck, datetime | None]]:
    """merge(), each check paired with root's record time when it came from
    root's record (or is the WARN about that record), else None."""
    now = now or datetime.now(timezone.utc)
    record, why = problem(paths, now)
    if record is None:
        return [(check, None) for check in live] + ([(why, now)] if why else [])
    merged = []
    for check in live:
        root = record.checks.get(check.name) if check.name in ROOT_CHECKS else None
        if root is not None and (check.status == "skip"
                                 or _SEVERITY[root.status] > _SEVERITY[check.status]):
            merged.append((from_root(root, record, now), record.written_at))
        else:
            merged.append((check, None))
    ran = {check.name for check in live}
    merged += [(from_root(root, record, now), record.written_at)
               for name, root in record.checks.items() if name in ROOT_CHECKS and name not in ran]
    return merged


def root_check(paths: BoxPaths, name: str,
               now: datetime | None = None) -> HealthCheck | None:
    """Root's result for one check, for doctor: the record's entry with its
    age, the WARN saying why there is none, or None when the record does not
    hold that check."""
    now = now or datetime.now(timezone.utc)
    record, why = problem(paths, now)
    if record is None:
        return why
    found = record.checks.get(name)
    return from_root(found, record, now) if found else None
