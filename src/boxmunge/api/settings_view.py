# SPDX-License-Identifier: Apache-2.0
"""settings.get: the box's off-site backup and alert settings, redacted here.

Redaction happens on the server, before the result schema check, with the
CLI's own rules (offsite_remote.mask, `backup-remote show`): a key ID or
Pushover user key as its last four characters at most, a secret key or
token only as "set", and an inline rclone connection string not at all.
The result schemas (VIEW) admit nothing else, so a regression fails the
call instead of leaking. Every plugin, whatever views it holds, gets this.
"""
from __future__ import annotations

from typing import Any

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, format_utc
from boxmunge.backup_evidence import sync_evidence
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.notify import pushover_credentials
from boxmunge.offsite_remote import CREDENTIALS, is_inline, mask, sections, split_remote
from boxmunge.state import StateError

MASKED = {"type": ["string", "null"], "pattern": r"\*{4}(?:[A-Za-z0-9+/=_.-]{4}| \(short; hidden\))"}
SET = {"type": ["string", "null"], "enum": ["set", None]}
TEXT = {"type": ["string", "null"], "maxLength": 300}
OFFSITE = obj({
    "configured": BOOLEAN, "inline": BOOLEAN, "remote": TEXT, "backend": TEXT,
    "bucket": TEXT, "path": TEXT, "region": TEXT, "provider": TEXT, "endpoint": TEXT,
    "key_id": MASKED, "key": SET, "max_age": TEXT, "lifecycle_external": BOOLEAN,
    "default_path": TEXT, "last_success": NULLABLE_TIMESTAMP, "failing_since": NULLABLE_TIMESTAMP,
})
ALERTS = obj({"configured": BOOLEAN, "user_key": MASKED, "app_token": SET})
VIEW = obj({"offsite": OFFSITE, "alerts": ALERTS})


def _section(paths, name: str) -> dict[str, str]:
    try:
        return sections(read_text_nofollow(paths.rclone_config)).get(name) or {}
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as e:
        raise ActionError(ErrorCode.FAILED, f"{paths.rclone_config} cannot be read ({e}). "
                          f"Inspect it over SSH: backup-remote show") from e


def _sync(paths) -> dict[str, str | None]:
    try:
        record = sync_evidence(paths)
    except StateError:
        return {"last_success": None, "failing_since": None}
    return {"last_success": format_utc(record.synced_at) if record.synced_at else None,
            "failing_since": format_utc(record.failing_since) if record.failing_since else None}


def offsite(paths, config: dict[str, Any]) -> dict[str, Any]:
    remote = str(config.get("backup_remote") or "")
    max_age = config.get("backup_remote_max_age")
    out: dict[str, Any] = {
        "configured": bool(remote), "inline": bool(remote) and is_inline(remote),
        "remote": None, "backend": None, "bucket": None, "path": None, "region": None,
        "provider": None, "endpoint": None, "key_id": None, "key": None,
        "max_age": None if max_age is None else str(max_age),
        "lifecycle_external": config.get("backup_remote_lifecycle") is not None,
        "default_path": str(config.get("hostname") or "") or None, **_sync(paths)}
    if not remote or out["inline"]:
        return out
    name, where = split_remote(remote)
    bucket, _, path = where.partition("/")
    section = _section(paths, name)
    backend = section.get("type") or None
    key_id_field, key_field = CREDENTIALS.get(backend or "", ("", ""))
    out.update(remote=name, backend=backend, bucket=bucket, path=path or None,
               region=section.get("region"), provider=section.get("provider"),
               endpoint=section.get("endpoint"),
               key_id=mask(section[key_id_field]) if section.get(key_id_field) else None,
               key="set" if key_field and section.get(key_field) else None)
    return out


def alerts(config: dict[str, Any]) -> dict[str, Any]:
    user_key, app_token = pushover_credentials(config)
    return {"configured": bool(user_key and app_token),
            "user_key": mask(user_key) if user_key else None,
            "app_token": "set" if app_token else None}


def view(paths) -> dict[str, Any]:
    try:
        config = load_config(paths)
        return {"offsite": offsite(paths, config), "alerts": alerts(config)}
    except ConfigError as e:
        raise ActionError(ErrorCode.FAILED, f"boxmunge.yml cannot be read: {e}") from e


def send_test_alert(paths) -> dict[str, Any]:
    """Send a test alert with the saved keys, through notify like real alerts."""
    from boxmunge.notify import notify
    try:
        configured = alerts(load_config(paths))["configured"]
    except ConfigError as e:
        raise ActionError(ErrorCode.FAILED, f"boxmunge.yml cannot be read: {e}") from e
    if not configured:
        raise ActionError(ErrorCode.INVALID_PARAMS, "Pushover keys are not set. Set them first.")
    if not notify(paths, "test alert", "If you see this, alerting from this box works.",
                  component="test-alert"):
        raise ActionError(ErrorCode.FAILED, "Pushover did not accept the test alert (the keys "
                          "were refused, or Pushover could not be reached from this box).")
    return {"sent": True}
