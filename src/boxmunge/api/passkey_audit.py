# SPDX-License-Identifier: Apache-2.0
"""Outcome reporting after a credential/ceremony mutation already happened."""
from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.log import log_error
from boxmunge.paths import BoxPaths


def outcome(audit: AuditLog, paths: BoxPaths, principal: str, action: str,
            state: str, params: dict) -> None:
    record_outcome(audit, paths, audit_record(principal, action, state, params=params))


def record_outcome(audit: AuditLog, paths: BoxPaths, record: dict) -> None:
    """Append a whole audit line about something that already happened."""
    action, state = record["action"], record["outcome"]
    try:
        audit.append(record)
    except AuditError as exc:
        log_error("ui", f"Could not record {action} outcome {state}: {exc}", paths)
        from boxmunge.notify import notify  # alert channels load only when one is sent
        notify(paths, "boxmunge: passkey audit failed",
               f"{action} ended {state}, but its outcome could not be recorded. "
               "Inspect the audit log and ui passkeys list before retrying.",
               component="ui", priority=1)
