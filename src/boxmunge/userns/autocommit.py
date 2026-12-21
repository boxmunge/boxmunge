# SPDX-License-Identifier: Apache-2.0
"""Hourly userns commit: continuous clean coverage and a fresh health report."""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone

from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import LockError
from boxmunge.log import log_error, log_operation
from boxmunge.notify import notify
from boxmunge.userns import soak_ledger
from boxmunge.userns.commit import SOAK, commit
from boxmunge.userns.durable import NotDurable
from boxmunge.userns.images import ImageError
from boxmunge.userns.offset import RemapError
from boxmunge.userns.journal import JournalError, State, load_journal, save_journal, state
from boxmunge.userns.soak_ledger import ledger_reason, timestamp
from boxmunge.userns.switch import MigrationError

COMPONENT = "userns-commit"
HEALTH_CONTEXT = "BOXMUNGE_USERNS_COMMIT_CHECK"
BLOCKED_ITEM = "autocommit-blocked"
# Daily alert budgets: a commit that stopped part-way (no rollback any more)
# must never be hidden by the routine "blocked" alert of the same day.
BLOCKED_ALERT, STOPPED_ALERT = "autocommit", "autocommit-stopped"


def fresh_health(paths) -> list[str]:
    """The bounded, independently parsed health --json report; uncertainty blocks."""
    from boxmunge.commands.userns_cmd import SHIM_LOCK_FD, _held_on
    inherited = (SHIM_LOCK_FD,) if _held_on(SHIM_LOCK_FD, paths.upgrade_lock) else ()
    try:
        result = subprocess.run(
            [str(paths.root / "bin" / "boxmunge-server"), "health", "--json"],
            capture_output=True, text=True, check=False, timeout=180,
            env={**os.environ, HEALTH_CONTEXT: "1"}, pass_fds=inherited)
        doc = json.loads(result.stdout)
        if (not isinstance(doc, dict) or not isinstance(doc.get("checks"), list)
                or not doc["checks"] or result.returncode not in (0, 1, 2)):
            raise ValueError("not a health report")
        checks = doc["checks"]
        names = set()
        for row in checks:
            if (not isinstance(row, dict) or not isinstance(row.get("name"), str)
                    or not row["name"] or row["name"] in names
                    or row.get("status") not in ("ok", "warn", "error", "skip")
                    or not isinstance(row.get("detail"), str)):
                raise ValueError("invalid or duplicate health row")
            names.add(row["name"])
        if "docker-userns" not in names:
            raise ValueError("docker-userns row is missing")
        expected = 2 if any(r["status"] == "error" for r in checks) else (
            1 if any(r["status"] == "warn" for r in checks) else 0)
        if (type(doc.get("exit_code")) is not int or doc["exit_code"] != expected
                or type(doc.get("healthy")) is not bool or doc["healthy"] != (expected == 0)
                or result.returncode != expected):
            raise ValueError("health exit status disagrees with its report")
        return [f"{r['name']}: {r['detail']}" for r in checks
                if r["status"] == "error" or (r["name"] == "docker-userns" and r["status"] != "ok")]
    except subprocess.TimeoutExpired:
        return ["fresh health timed out after 180 seconds"]
    except (OSError, ValueError, TypeError) as exc:
        return [f"fresh health has no valid report: {exc}"]


def deferred(paths) -> bool:
    return os.path.lexists(paths.probation) or any(
        os.path.lexists(paths.root / f"env-{slot}" / marker)
        for slot in ("a", "b") for marker in ("upgrade-inflight", "rollback-inflight"))


def blocked_reason(paths, journal, now: datetime) -> str | None:
    if deferred(paths):
        return "an upgrade probation or interrupted upgrade/rollback is open"
    reason = ledger_reason(paths, journal.applied_at, now, require_coverage=False)
    if reason:
        return reason
    if now < soak_ledger.commit_due(paths, journal.applied_at, timestamp(journal.applied_at)):
        return None
    return journal.items.get(BLOCKED_ITEM)


def _blocked(paths, reason: str, now: datetime, *, alert_key: str = BLOCKED_ALERT,
             title: str = "Automatic userns commit blocked") -> None:
    """Keep the reason in the latest journal and share the existing alert ledger.

    Reloading preserves a commit-before marker written by a failed commit;
    the caller's earlier journal object must never overwrite that progress.
    A malformed journal is left untouched, but can still alert once a day.
    """
    from boxmunge.health_checks.userns import alert_once
    log_error(COMPONENT, f"Automatic commit blocked: {reason}", paths)
    try:
        latest = load_journal(paths)
    except (OSError, JournalError) as exc:
        log_error(COMPONENT, f"Cannot record the automatic commit reason in the journal: {exc}", paths)
        latest = None
    # The journal first: a busy alert lock must not lose the reason.
    if latest is not None:
        latest.items[BLOCKED_ITEM] = reason
        try:
            save_journal(paths, latest)
        except (OSError, JournalError) as exc:
            log_error(COMPONENT, f"Cannot record the automatic commit reason in the journal: {exc}", paths)
    try:
        alert_once(paths, alert_key, now,
                   lambda: notify(paths, title, reason, component=COMPONENT, priority=1))
    except LockError as exc:
        log_error(COMPONENT, f"Automatic commit alert not sent: {exc}", paths)


def _run(paths, now: datetime) -> int:
    try:
        journal = load_journal(paths)
    except (OSError, JournalError) as exc:
        _blocked(paths, f"cannot read migration journal: {exc}", now)
        return 0
    if state(journal) not in (State.APPLIED, State.COMMITTING):
        return 0
    if deferred(paths):
        return 0
    try:
        applied = timestamp(journal.applied_at)
    except ValueError as exc:
        _blocked(paths, f"cannot read migration time: {exc}", now)
        return 0
    if now < applied + SOAK:
        return 0
    # A commit that stopped part-way has deleted part of the old root, so
    # there is no rollback left to protect: resume it without the coverage.
    reason = (None if state(journal) is State.COMMITTING
              else ledger_reason(paths, journal.applied_at, now, require_coverage=False))
    if not reason and state(journal) is State.APPLIED:
        if now < soak_ledger.commit_due(paths, journal.applied_at, applied):
            return 0
    if not reason:
        reason = "; ".join(fresh_health(paths))
    if not reason:
        from boxmunge.userns.soak_faults import running_faults
        reason = "; ".join(running_faults(paths, journal))
    if reason:
        _blocked(paths, reason, now)
        return 0
    audit = AuditLog(paths.audit_log, create=False)
    params = {"automatic": True, "applied_at": journal.applied_at}
    audit.append(audit_record("operator:supervisor", "userns.commit", "accepted", params=params))
    try:
        commit(paths, now=now, alert=False)
    except (MigrationError, OSError, DockerError, RemapError, ImageError, NotDurable) as exc:
        audit.append(audit_record("operator:supervisor", "userns.commit", "failed", params=params,
                                  message=str(exc)))
        if state(load_journal(paths)) is State.COMMITTING:
            _blocked(paths, f"commit stopped part-way: {exc}. The old Docker root is partly deleted, "
                     "so rollback is no longer offered. The next hourly run resumes the commit; "
                     "to finish it now, fix the cause and run: "
                     "sudo /opt/boxmunge/bin/boxmunge-upgrade userns-commit",
                     now, alert_key=STOPPED_ALERT, title="Userns commit stopped part-way")
        else:
            _blocked(paths, f"commit stopped: {exc}", now)
        return 0
    audit.append(audit_record("operator:supervisor", "userns.commit", "succeeded", params=params))
    latest = load_journal(paths)
    if latest is None:
        raise JournalError("the committed migration journal is missing")
    latest.items.pop(BLOCKED_ITEM, None)
    save_journal(paths, latest)
    log_operation(COMPONENT, "Userns migration committed automatically; rollback is no longer offered", paths)
    notify(paths, "userns migration committed", "The old Docker root is deleted; rollback is "
           "no longer offered.", component=COMPONENT, priority=0)
    return 0


def run_auto(paths, *, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    try:
        return _run(paths, now)
    except Exception as exc:  # noqa: BLE001 -- alert, then fail the systemd unit
        _blocked(paths, f"unexpected {type(exc).__name__}: {exc}", now)
        raise
