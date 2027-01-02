# SPDX-License-Identifier: Apache-2.0
"""Durable high-risk approval outbox, sent only during the normal nightly run."""
from boxmunge.api.admission import canonical, parse
from boxmunge.api.plan_text import describe
from boxmunge.api import root_state
from boxmunge.api.root_state import lock as exclusive_lock
from boxmunge.state import StateError


def read(paths):
    try:
        raw = root_state.read(root_state.path(paths, "ui-digest.json"), limit=4 * 1024 * 1024)
        doc = parse(raw) if raw is not None else {"version": 1, "approvals": {}}
        if (not isinstance(doc, dict) or set(doc) != {"version", "approvals"}
                or type(doc["version"]) is not int or doc["version"] != 1
                or not isinstance(doc["approvals"], dict) or len(doc["approvals"]) > 4096
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in doc["approvals"].items())):
            raise ValueError("invalid approval digest")
        return doc["approvals"]
    except (ValueError, TypeError, OSError) as exc:
        raise StateError(f"Cannot read the UI approval digest: {exc}. Inspect config/ui-state/ui-digest.json over SSH before approving more actions.") from exc


def _write(paths, records):
    text = canonical({"version": 1, "approvals": records}) + "\n"
    if len(text.encode()) > 4 * 1024 * 1024 or len(records) > 4096:
        raise StateError("Approval digest is full. Run the nightly maintenance task and inspect its notification settings before approving more actions.")
    root_state.write(root_state.path(paths, "ui-digest.json"), text)


def record(paths, approval):
    with exclusive_lock(root_state.path(paths, "ui-digest.lock")):
        records = read(paths)
        payload = approval["payload"]
        records[approval["id"]] = describe(payload["action"], payload["params"], payload["plan"])
        _write(paths, records)


def send_nightly(paths):
    """One daily batch, never a per-action notification or phone approval."""
    import os
    if os.geteuid() != root_state.OWNER:
        from boxmunge.access import caller
        if caller.is_deploy_session(os.environ) and not caller.calling_session(paths).is_owner:
            raise PermissionError("The approval digest is sent by the box's timer or its owner.")
        from boxmunge.api.local_rpc import Client
        Client().call("operator", {"operation": "digest", "value": ""})
        return
    if not os.path.lexists(paths.config / "ui.json"):
        # No UI, so no approvals: touch nothing. A UI-less box's ui-state
        # stays empty, which the 0.12.10 migration rollback relies on.
        return
    from boxmunge.notify import notify
    from boxmunge.api.audit import AuditLog, audit_record
    with exclusive_lock(root_state.path(paths, "ui-digest.lock")):
        records = read(paths)
    if not records:
        return
    audit = AuditLog(paths.audit_log, create=False)
    audit.append(audit_record("operator:supervisor", "ui.digest", "accepted", params={"approvals": list(records)}))
    from boxmunge.log import log_operation
    text = "\n\n".join(records.values())
    # The normal notification transport caps its message. Keep the complete
    # digest in the operator log as well, with the existing truncation notice.
    log_operation("ui-digest", "Nightly approved dashboard actions", paths,
                  detail={"approvals": records})
    if not notify(paths, "boxmunge: nightly approved actions", text,
                  component="ui-digest", priority=-1):
        return
    with exclusive_lock(root_state.path(paths, "ui-digest.lock")):
        current = read(paths)
        for identifier in records:
            current.pop(identifier, None)
        _write(paths, current)
    audit.append(audit_record("operator:supervisor", "ui.digest", "succeeded", params={"approvals": list(records)}))
