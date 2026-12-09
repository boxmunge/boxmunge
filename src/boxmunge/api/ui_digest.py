# SPDX-License-Identifier: Apache-2.0
"""Durable high-risk approval outbox, sent only during the normal nightly run."""
from boxmunge.api.admission import canonical, parse
from boxmunge.api.plan_text import describe
from boxmunge.fileutil import atomic_write_text, exclusive_lock
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.state import StateError


def read(paths):
    try:
        raw = read_text_nofollow_or_none(paths.state / "ui-digest.json", limit=4 * 1024 * 1024)
        doc = parse(raw) if raw is not None else {"version": 1, "approvals": {}}
        if (not isinstance(doc, dict) or set(doc) != {"version", "approvals"}
                or type(doc["version"]) is not int or doc["version"] != 1
                or not isinstance(doc["approvals"], dict) or len(doc["approvals"]) > 4096
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in doc["approvals"].items())):
            raise ValueError("invalid approval digest")
        return doc["approvals"]
    except (ValueError, TypeError, OSError) as exc:
        raise StateError(f"Cannot read the UI approval digest: {exc}. Inspect state/ui-digest.json over SSH before approving more actions.") from exc


def _write(paths, records):
    text = canonical({"version": 1, "approvals": records}) + "\n"
    if len(text.encode()) > 4 * 1024 * 1024 or len(records) > 4096:
        raise StateError("Approval digest is full. Run the nightly maintenance task and inspect its notification settings before approving more actions.")
    atomic_write_text(paths.state / "ui-digest.json", text, mode=0o600, refuse_link=True)


def record(paths, approval):
    with exclusive_lock(paths.state / "ui-digest.lock"):
        records = read(paths)
        payload = approval["payload"]
        records[approval["id"]] = describe(payload["action"], payload["params"], payload["plan"])
        _write(paths, records)


def send_nightly(paths):
    """One daily batch, never a per-action notification or phone approval."""
    from boxmunge.notify import notify
    from boxmunge.api.audit import AuditLog, audit_record
    with exclusive_lock(paths.state / "ui-digest.lock"):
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
    with exclusive_lock(paths.state / "ui-digest.lock"):
        current = read(paths)
        for identifier in records:
            current.pop(identifier, None)
        _write(paths, current)
    audit.append(audit_record("operator:supervisor", "ui.digest", "succeeded", params={"approvals": list(records)}))
