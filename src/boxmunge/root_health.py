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
as a missing or stale record (one WARN), never as current data.

What: per check its name, status and detail (one line: the reason and its
remedy, as health prints them), and when root wrote it. Every detail is
scrubbed first (scrub): secret-shaped text and this box's own secret
values (host secrets.env, credential keys in boxmunge.yml) never reach the
file, whichever check read them.
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import yaml

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, read_bytes_nofollow
from boxmunge.paths import BoxPaths

VERSION = 1
NAME = "root-health-record"
STALE_AFTER = timedelta(minutes=15)
MAX_DETAIL = 600
TRUSTED_UID = 0   # tests point it at their own uid
_READ_LIMIT = 256 * 1024

# The checks that need root for some or all of their verdict: as deploy they
# skip (a PermissionError, or an explicit "needs root") or see only part of
# what root sees. Root's tick runs these, and only these.
ROOT_CHECKS = frozenset({
    "age-key", "aide", "app-admin", "appearance", "backup-signing",
    "crowdsec-bouncer", "crowdsec-firewall", "crowdsec-online", "dashboard-version",
    "docker-patching", "docker-userns", "fail2ban", "offsite-retention",
    "overlay-regen", "platform-files", "plugin-runner", "retention-bounds",
    "retention-holds", "sshd-deploy-env", "ufw", "ui-walls",
})

_SEVERITY = {"skip": -1, "ok": 0, "warn": 1, "error": 2}
_REDACTED = "[redacted]"
_SECRET_SHAPES = (
    re.compile(r"AGE-SECRET-KEY-[0-9A-Za-z]+"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
               re.S),
    re.compile(r"(?i)\bbearer\s+[^\s'\",;]{6,}"),
    re.compile(r"(?i)\b(token|secret|password|passwd|passphrase|app_token|user_key)"
               r"\s*[=:]\s*['\"]?[^\s'\",;]{6,}"),
)
# Every value under such a key, at any depth (webhooks: their URLs are secrets too).
_CREDENTIAL_KEY = re.compile(
    r"(?i)(token|secret|password|passwd|passphrase|credential|webhook|_key$|^key$)")
_MIN_VALUE = 6   # shorter values are too common to scrub without mangling the text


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
    secrets = _secret_values(paths)
    doc = {
        "version": VERSION,
        "written_at": (now or datetime.now(timezone.utc)).isoformat(),
        "checks": [{"name": c.name, "status": c.status, "detail": scrub(c.detail, secrets)}
                   for c in checks if c.name in ROOT_CHECKS],
    }
    group = os.stat(paths.state).st_gid   # state/ is deploy's
    atomic_write_bytes(paths.root_health, (json.dumps(doc, indent=1) + "\n").encode(),
                       mode=0o640, owner=(os.geteuid(), group))


def scrub(detail: str, secrets: frozenset[str]) -> str:
    """`detail` as one line of at most MAX_DETAIL characters, with every
    secret-shaped run and every value in `secrets` replaced."""
    for value in sorted(secrets, key=len, reverse=True):
        detail = detail.replace(value, _REDACTED)
    for shape in _SECRET_SHAPES:
        detail = shape.sub(_REDACTED, detail)
    detail = " ".join(detail.split())
    return detail if len(detail) <= MAX_DETAIL else detail[:MAX_DETAIL - 1] + "…"


def _secret_values(paths: BoxPaths) -> frozenset[str]:
    """Values in host secrets.env and under credential-named keys of
    boxmunge.yml. A missing file holds none; one that cannot be read or
    parsed raises."""
    found: set[str] = set()
    try:
        text = read_bytes_nofollow(paths.host_secrets).decode("utf-8")
    except FileNotFoundError:
        text = ""
    for line in text.split("\n"):
        key, sep, raw = line.partition("=")
        if sep and not key.lstrip().startswith("#"):
            found.add(raw.strip())
            found.add(raw.strip().strip("'\""))
    try:
        config = yaml.safe_load(read_bytes_nofollow(paths.config_file).decode("utf-8"))
    except FileNotFoundError:
        config = None
    _credentials(config, found, credential=False)
    return frozenset(v for v in found if len(v) >= _MIN_VALUE)


def _credentials(node: Any, found: set[str], *, credential: bool) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _credentials(value, found,
                         credential=credential or bool(_CREDENTIAL_KEY.search(str(key))))
    elif isinstance(node, list):
        for item in node:
            _credentials(item, found, credential=credential)
    elif credential and isinstance(node, (str, int)) and not isinstance(node, bool):
        found.add(str(node))


# --- reading (deploy's health and doctor) -----------------------------------

def read_record(paths: BoxPaths) -> Record | None:
    """Root's record; None when there is none. Raises RecordUnusable for one
    deploy could have made or changed, or that does not parse."""
    path = paths.root_health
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
        data = f.read(_READ_LIMIT + 1)
    try:
        doc = json.loads(data[:_READ_LIMIT])
        if doc["version"] != VERSION:
            raise ValueError(f"version {doc['version']!r}, not {VERSION}")
        written = datetime.fromisoformat(doc["written_at"])
        if written.tzinfo is None:
            raise ValueError("written_at has no time zone")
        checks = {e["name"]: HealthCheck(e["name"], e["status"], e["detail"])
                  for e in doc["checks"] if e["status"] in _SEVERITY}
    except (ValueError, KeyError, TypeError) as e:
        raise RecordUnusable(f"{path} does not parse ({type(e).__name__}: {e})") from e
    return Record(written, checks)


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
        record = read_record(paths)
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
    now = now or datetime.now(timezone.utc)
    record, why = problem(paths, now)
    if record is None:
        return [*live, why] if why else live
    merged = []
    for check in live:
        root = record.checks.get(check.name) if check.name in ROOT_CHECKS else None
        if root is not None and (check.status == "skip"
                                 or _SEVERITY[root.status] > _SEVERITY[check.status]):
            check = from_root(root, record, now)
        merged.append(check)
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
