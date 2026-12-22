# SPDX-License-Identifier: Apache-2.0
"""settings.get: the box's off-site backup and alert settings, redacted here.

Redaction happens on the server, before the result schema check, with the
CLI's own rules (offsite_remote.mask, `backup-remote show`): a key ID or
Pushover user key as its last four characters at most, a secret key or
token only as "set", and an inline rclone connection string not at all.
The result schemas (VIEW) admit nothing else, so a regression fails the
call instead of leaking. Every plugin, whatever views it holds, gets this.

`channels` lists every usable alert channel, Pushover included: its
non-secret target (a host or a chat ID), each secret as mask() at most (a
URL secret as scheme://host and its last four), and its last attempt.
`broken` names each entry that cannot be used, and why (never a value).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.alert_channels import ALL_TYPES, CHAT_ID_PATTERN, NAME_PATTERN, Channel, channels
from boxmunge.alert_channels.urls import MAX_URL, host_label
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP, format_utc
from boxmunge.backup_evidence import sync_evidence
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.notify import pushover_credentials
from boxmunge.offsite_remote import CREDENTIALS, is_inline, mask, sections, split_remote
from boxmunge.state import StateError

_MASK = r"\*{4}(?:[A-Za-z0-9+/=_.-]{4}| \(short; hidden\))"
MASKED = {"type": ["string", "null"], "pattern": _MASK}
URL_MASKED = {"type": ["string", "null"],
              "pattern": r"(?:https?://[A-Za-z0-9.:-]{1,253}|<invalid url>) " + _MASK}
SET = {"type": ["string", "null"], "enum": ["set", None]}
TEXT = {"type": ["string", "null"], "maxLength": 300}
OFFSITE = obj({
    "configured": BOOLEAN, "inline": BOOLEAN, "remote": TEXT, "backend": TEXT,
    "bucket": TEXT, "path": TEXT, "region": TEXT, "provider": TEXT, "endpoint": TEXT,
    "key_id": MASKED, "key": SET, "max_age": TEXT, "lifecycle_external": BOOLEAN,
    "default_path": TEXT, "last_success": NULLABLE_TIMESTAMP, "failing_since": NULLABLE_TIMESTAMP,
})
ALERTS = obj({"configured": BOOLEAN, "user_key": MASKED, "app_token": SET})
# Every secret any channel type has (Pushover's too); a URL secret as host plus mask.
URL_SECRETS = frozenset({"webhook_url"})
SECRET_NAMES = ("user_key", "app_token", "topic", "token", "bot_token", "webhook_url",
                "hmac_secret")
LAST = {"type": ["object", "null"], "additionalProperties": False,
        "required": ["at", "ok", "reason", "retry_after"],
        "properties": {"at": TIMESTAMP, "ok": BOOLEAN,
                       "reason": {"type": ["string", "null"], "maxLength": 500},
                       "retry_after": NULLABLE_TIMESTAMP}}
CHANNEL = obj({
    "name": {"type": "string", "pattern": NAME_PATTERN},
    "type": {"type": "string", "enum": list(ALL_TYPES)},
    "target": TEXT, "allow_private": BOOLEAN, "last": LAST,
    # The non-secret fields a change form fills in, whole: ntfy's server URL
    # (its port and path too) and Telegram's chat ID; null for other types.
    "server": {"type": ["string", "null"], "maxLength": MAX_URL},
    "chat_id": {"type": ["string", "null"], "pattern": CHAT_ID_PATTERN},
    "last_problem": {"type": ["string", "null"], "maxLength": 1000},
    "secrets": obj({k: URL_MASKED if k in URL_SECRETS else MASKED for k in SECRET_NAMES}),
})
BROKEN = obj({"name": {"type": "string", "maxLength": 64},
              "problem": {"type": "string", "maxLength": 4000}})
VIEW = obj({"offsite": OFFSITE, "alerts": ALERTS,
            "channels": {"type": "array", "items": CHANNEL},
            "broken": {"type": "array", "items": BROKEN}})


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


def _target(channel: Channel) -> str | None:
    """Where the channel sends, without a secret: a host or a chat ID."""
    fields = channel.fields
    if channel.type == "ntfy":
        return host_label(str(fields["server"]))
    if channel.type == "telegram":
        return str(fields["chat_id"])
    if "webhook_url" in fields:
        return host_label(str(fields["webhook_url"]))
    return None


def masked(name: str, value: Any) -> str | None:
    """A secret as the view shows it: mask(), a URL secret with its host."""
    if value is None or value == "":
        return None
    value = str(value)
    return f"{host_label(value)} {mask(value)}" if name in URL_SECRETS else mask(value)


def _last(paths, name: str) -> tuple[dict[str, Any] | None, str | None]:
    """(the channel's last attempt, None), or (None, why it cannot be shown
    and the fix): one unusable record never hides the other channels."""
    from boxmunge.alert_channels.status import last_attempt
    status, problem = last_attempt(paths, name)
    if status is None:
        return None, problem
    return ({"at": format_utc(status.at), "ok": status.ok, "reason": status.reason,
             "retry_after": format_utc(status.retry_after) if status.retry_after else None},
            None)


def channel_view(paths, channel: Channel) -> dict[str, Any]:
    last, problem = _last(paths, channel.name)
    return {"name": channel.name, "type": channel.type, "target": _target(channel),
            "allow_private": channel.fields.get("allow_private") is True,
            "server": str(channel.fields["server"]) if channel.type == "ntfy" else None,
            "chat_id": str(channel.fields["chat_id"]) if channel.type == "telegram" else None,
            "last": last, "last_problem": problem,
            "secrets": {k: masked(k, channel.fields.get(k)) for k in SECRET_NAMES}}


def _config(paths) -> dict[str, Any]:
    try:
        return load_config(paths)
    except ConfigError as e:
        raise ActionError(ErrorCode.FAILED, f"boxmunge.yml cannot be read: {e}") from e


def view(paths) -> dict[str, Any]:
    config = _config(paths)
    try:
        usable, broken = channels(config)
        return {"offsite": offsite(paths, config), "alerts": alerts(config),
                "channels": [channel_view(paths, c) for c in usable],
                "broken": [{"name": name, "problem": problem} for name, problem in broken]}
    except ConfigError as e:
        raise ActionError(ErrorCode.FAILED, f"boxmunge.yml cannot be read: {e}") from e


def _test(box: str) -> Any:
    from boxmunge.alert_channels.send import Alert
    return Alert(box=box, title="test alert",
                 message="If you see this, alerting from this box works.", priority=0,
                 component="test-alert", time=datetime.now(timezone.utc))


def _deliver(paths, targets: list[Channel], alert: Any) -> list[Any]:
    from boxmunge.alert_channels.send import deliver
    return deliver(paths, targets, alert)


def _outcome(o: Any) -> dict[str, Any]:
    return {"name": o.name, "type": o.type, "delivered": o.delivered is True,
            "reason": o.reason}


def send_test_alert(paths) -> dict[str, Any]:
    """Send a test alert to every usable channel, recording each attempt."""
    config = _config(paths)
    usable, _broken = channels(config)
    if not usable:
        raise ActionError(ErrorCode.INVALID_PARAMS, "No alert channel is set up. Set one up "
                          "first.")
    results = [_outcome(o) for o in _deliver(paths, usable, _test(str(config["hostname"])))]
    if not any(r["delivered"] for r in results):
        raise ActionError(ErrorCode.FAILED, "No channel delivered the test alert: " + "; ".join(
            f"{r['name']} ({r['type']}): {r['reason'] or 'no reason given'}" for r in results))
    return {"sent": True, "channels": results}


def send_test_channel(paths, name: str) -> dict[str, Any]:
    """Send a test alert to one usable channel, recording the attempt."""
    config = _config(paths)
    usable, broken = channels(config)
    channel = next((c for c in usable if c.name == name), None)
    if channel is None:
        why = next((p for n, p in broken if n == name), None)
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          f"The alert channel {name} cannot be used: {why}" if why
                          else f"No alert channel is named {name}.")
    result = _outcome(_deliver(paths, [channel], _test(str(config["hostname"])))[0])
    if not result["delivered"]:
        raise ActionError(ErrorCode.FAILED, f"The {channel.type} channel {name} did not deliver "
                          f"the test alert: {result['reason'] or 'no reason given'}.")
    return {"name": name, "type": channel.type, "sent": True}
