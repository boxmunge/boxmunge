# SPDX-License-Identifier: Apache-2.0
"""Membership notices: printed, written as an audit line and sent as a
priority-0 Pushover notice (brief §4.1: joins, leaves, role collisions and
re-enables). A notice never carries a secret, a personal detail or a link.

A notice whose audit line or Pushover message could not be delivered says so
on the deploy's output, and the failure is logged; the change it reports has
already been made in the identity service, so it is not undone.
"""
from __future__ import annotations

from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.log import log_error
from boxmunge.notify import notify

ACTION = "identity.notice"
TITLE = "Identity realm change"


def deliver(paths, actor: str, project: str | None, notices: list[str], *, out=print) -> None:
    for notice in notices:
        out(notice)
        try:
            AuditLog(paths.audit_log, create=False).append(
                audit_record(actor, ACTION, "succeeded", params={"project": project}, message=notice))
        except AuditError as exc:
            out(f"WARNING: the audit line for this notice could not be written: {exc}")
            log_error("identity", f"Audit line not written for an identity notice: {exc}", paths,
                      project=project)
        if not notify(paths, TITLE, notice, component="identity", project=project, priority=0):
            out("WARNING: this notice was not sent by Pushover (the log says why).")
