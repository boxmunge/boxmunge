# SPDX-License-Identifier: Apache-2.0
"""A preservation hold, and the checks every value in it passes.

The same checks run on the operator's input (HoldError, a usage problem) and
on every hold read back from root's record (store.py turns them into
HoldStateError): a record that fails them is not trusted at all.

Sources:
    journal     the systemd journal (sshd, sudo, Docker, boxmunge's timers)
    crowdsec    CrowdSec's database and its own log files (in part: PARTLY)
    fail2ban    fail2ban's log file                       (in part: PARTLY)
    audit       auditd's logs
    boxlogs     boxmunge.log's daily archives
    containers  the containers' json-file logs   (in part: PARTLY; a project
                hold: its container log lines, from age-based scrubbing)
    caddy       Caddy's access and runtime log    (in part: PARTLY; a project
                hold: its domains' lines)
    offsite     off-site backup snapshots (off-site expiry, through
                offsite_mirror: backup-sync runs as deploy)

A project hold covers only the sources that can be split by project
(PROJECT_SOURCES); journal, CrowdSec, fail2ban, auditd and boxmunge.log are
shared by every project, so only a box hold can keep them.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from boxmunge.paths import InvalidProjectName, validate_storage_project_name

SOURCES = ("journal", "crowdsec", "fail2ban", "audit", "boxlogs", "containers", "caddy",
           "offsite")
PROJECT_SOURCES = ("containers", "caddy", "offsite")
# Sources a hold protects only in part: a service's own rotation still
# deletes by age (it is not boxmunge's, and is not changed for a hold), or
# removing a container deletes its log (nothing that recreates one asks).
PARTLY = {
    "fail2ban": ("Debian's logrotate keeps 4 weekly files of fail2ban's log; lines older "
                 "than about 5 weeks are still removed during a hold: copy them aside now"),
    "crowdsec": ("CrowdSec still removes its own size-rotated log backups "
                 "(crowdsec-<time>.log) older than its log_max_age (28 days by default) "
                 "during a hold: copy them aside now"),
    "containers": ("recreating or removing a container (a deploy, rollback, staging teardown "
                   "or project-delete) deletes its log, held or not: copy it aside first, as "
                   "root: sudo sh -c 'umask 077; docker logs --timestamps <container> > "
                   "/root/<container>.log 2>&1'"),
    "caddy": ("recreating Caddy's container (a platform upgrade or Caddy image update) "
              "deletes its log, held or not: copy it aside first, as root: sudo sh -c "
              "'umask 077; docker logs --timestamps boxmunge-caddy > /root/boxmunge-caddy.log "
              "2>&1'"),
}
REASON_MAX = 300
RENEW_AFTER = timedelta(days=90)
_ID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")      # a ULID (boxmunge.ulid)
_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")


class HoldError(ValueError):
    """The operator's input is not a valid hold; the message says why."""


def check_reason(text: Any) -> str:
    """The reason, stripped. Plain printable text of 1..REASON_MAX characters:
    no control, format or line-separator characters."""
    if not isinstance(text, str):
        raise HoldError("the reason must be text")
    reason = text.strip()
    if not reason:
        raise HoldError("a reason is required: say why the logs are kept (no personal data)")
    if len(reason) > REASON_MAX:
        raise HoldError(f"the reason is {len(reason)} characters; at most {REASON_MAX}")
    if not reason.isprintable():
        raise HoldError("the reason holds a control, format or line-break character; "
                        "use plain printable text on one line")
    return reason


def check_id(text: Any) -> str:
    if not isinstance(text, str) or not _ID.fullmatch(text):
        raise HoldError("a hold id is 26 characters of 0-9 and A-Z as `hold list` shows "
                        "it (for example 01JF3Z8V4QK7W2M5N6P8R9S0TA)")
    return text


def check_project(name: Any) -> str:
    try:
        validate_storage_project_name(name)
    except InvalidProjectName as e:
        raise HoldError(str(e)) from e
    return name


def parse_sources(text: str | None, project: str | None) -> tuple[str, ...]:
    """The sources named in `text` (comma-separated), in SOURCES order; None:
    every source the scope can hold."""
    allowed = PROJECT_SOURCES if project is not None else SOURCES
    if text is None:
        return allowed
    names = text.split(",")
    unknown = [n for n in names if n not in SOURCES]
    if unknown:
        raise HoldError(f"--sources takes a comma-separated list of {', '.join(SOURCES)}; "
                        f"{ascii(unknown[0])} is not one of them")
    if len(set(names)) != len(names):
        raise HoldError("--sources names a source more than once")
    shared = [n for n in names if n not in allowed]
    if shared:
        raise HoldError(f"a project hold can keep only {', '.join(PROJECT_SOURCES)}: "
                        f"{', '.join(shared)} {'is' if len(shared) == 1 else 'are'} shared by "
                        f"every project, so only a box-wide hold (without --project) keeps "
                        f"{'it' if len(shared) == 1 else 'them'}")
    return tuple(s for s in SOURCES if s in names)


def who_from_env(environ: Mapping[str, str], uid: int) -> dict[str, Any]:
    """The operator behind this root process: sudo's SUDO_USER and SUDO_UID,
    never an argument. Without sudo (a root login) both are None."""
    user, sudo_uid = environ.get("SUDO_USER"), environ.get("SUDO_UID")
    if user is not None and not _USER.fullmatch(user):
        raise HoldError("SUDO_USER is not a login name; run the command through sudo as "
                        "yourself")
    if sudo_uid is not None and not sudo_uid.isdigit():
        raise HoldError("SUDO_UID is not a number; run the command through sudo as yourself")
    return {"sudo_user": user, "sudo_uid": None if sudo_uid is None else int(sudo_uid),
            "uid": uid}


def who_label(who: Mapping[str, Any]) -> str:
    if who.get("sudo_user") is None:
        return "root (not through sudo)"
    return f"{who['sudo_user']} (uid {who.get('sudo_uid')})"


@dataclass(frozen=True)
class Hold:
    id: str
    reason: str
    project: str | None            # None: box-wide
    sources: tuple[str, ...]
    who: dict[str, Any]
    started_at: datetime
    renewed_at: datetime | None = None
    renewed_by: dict[str, Any] | None = None
    ended_at: datetime | None = None
    ended_by: dict[str, Any] | None = None
    # Random, root's record only: keys the digest the audit log carries
    # (actions.details_digest), so a reader of that log cannot guess its way
    # from the digest to the reason or project.
    salt: str = field(default_factory=lambda: secrets.token_hex(16))

    @property
    def open(self) -> bool:
        return self.ended_at is None

    @property
    def scope(self) -> str:
        return "box" if self.project is None else f"project {self.project}"

    @property
    def clock(self) -> datetime:
        """When the 90-day renewal clock last started."""
        return self.renewed_at or self.started_at

    def renew_by(self) -> datetime:
        return self.clock + RENEW_AFTER

    def overdue(self, now: datetime) -> bool:
        return self.open and now - self.clock >= RENEW_AFTER

    def covers(self, source: str, project: str | None = None) -> bool:
        """Open, keeps `source`, and box-wide or for `project`."""
        return (self.open and source in self.sources
                and (self.project is None or self.project == project))

    def renewed(self, at: datetime, by: dict[str, Any]) -> "Hold":
        return replace(self, renewed_at=at, renewed_by=by)

    def ended(self, at: datetime, by: dict[str, Any]) -> "Hold":
        return replace(self, ended_at=at, ended_by=by)

    def to_doc(self) -> dict[str, Any]:
        return {"id": self.id, "reason": self.reason,
                "scope": "box" if self.project is None else {"project": self.project},
                "sources": list(self.sources), "who": self.who,
                "started_at": self.started_at.isoformat(),
                "renewed_at": _iso(self.renewed_at), "renewed_by": self.renewed_by,
                "ended_at": _iso(self.ended_at), "ended_by": self.ended_by, "salt": self.salt}

    @classmethod
    def from_doc(cls, doc: Any, now: datetime) -> "Hold":
        """Raises HoldError for anything not exactly as to_doc writes it,
        including a time outside YEARS or more than CLOCK_SLACK after `now`
        (a hold started in the future would never come due for renewal)."""
        if not isinstance(doc, dict) or set(doc) != _FIELDS:
            raise HoldError("a hold entry does not have exactly the fields boxmunge writes")
        scope = doc["scope"]
        if scope == "box":
            project = None
        elif isinstance(scope, dict) and set(scope) == {"project"}:
            project = check_project(scope["project"])
        else:
            raise HoldError("a hold's scope is neither 'box' nor one project")
        sources = doc["sources"]
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            raise HoldError("a hold's sources are not a list of names")
        if tuple(sources) != parse_sources(",".join(sources), project):
            raise HoldError("a hold's sources are not valid for its scope")
        hold = cls(check_id(doc["id"]), check_reason(doc["reason"]), project, tuple(sources),
                   _who(doc["who"]), _when(doc["started_at"]),
                   _when(doc["renewed_at"], optional=True), _who(doc["renewed_by"], True),
                   _when(doc["ended_at"], optional=True), _who(doc["ended_by"], True),
                   _salt(doc["salt"]))
        times = [t for t in (hold.started_at, hold.renewed_at, hold.ended_at) if t is not None]
        if any(t > now + CLOCK_SLACK or t < hold.started_at for t in times) or (
                hold.ended_at and hold.renewed_at and hold.ended_at < hold.renewed_at):
            raise HoldError("a hold holds a time in the future, or a renewal or end before "
                            "its start")
        if hold.reason != doc["reason"]:
            raise HoldError("a hold's reason has surrounding blanks boxmunge never writes")
        if (hold.renewed_at is None) != (hold.renewed_by is None) or \
                (hold.ended_at is None) != (hold.ended_by is None):
            raise HoldError("a hold's renewal or end lacks its time or its operator")
        return hold


_FIELDS = frozenset({"id", "reason", "scope", "sources", "who", "started_at", "renewed_at",
                     "renewed_by", "ended_at", "ended_by", "salt"})
YEARS = (2020, 2200)                 # any time a record can hold; arithmetic on it is safe
CLOCK_SLACK = timedelta(days=1)
_SALT = re.compile(r"[0-9a-f]{32}")


def _salt(value: Any) -> str:
    if not isinstance(value, str) or not _SALT.fullmatch(value):
        raise HoldError("a hold's salt is not as boxmunge writes it")
    return value


def _iso(when: datetime | None) -> str | None:
    return None if when is None else when.isoformat()


def _when(value: Any, optional: bool = False) -> datetime | None:
    if value is None and optional:
        return None
    try:
        when = datetime.fromisoformat(value) if isinstance(value, str) else None
        when = None if when is None or when.tzinfo is None else when.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        when = None
    if when is None or not YEARS[0] <= when.year <= YEARS[1]:
        raise HoldError(f"a hold holds a time that is not an ISO time with a time zone "
                        f"between {YEARS[0]} and {YEARS[1]}")
    return when


def _who(value: Any, optional: bool = False) -> dict[str, Any] | None:
    if value is None and optional:
        return None
    ok = (isinstance(value, dict) and set(value) == {"sudo_user", "sudo_uid", "uid"}
          and (value["sudo_user"] is None
               or (isinstance(value["sudo_user"], str) and _USER.fullmatch(value["sudo_user"])))
          and all(v is None or (type(v) is int and v >= 0)
                  for v in (value["sudo_uid"], value["uid"])))
    if not ok:
        raise HoldError("a hold's operator entry is not as boxmunge writes it")
    return value
