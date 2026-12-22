# SPDX-License-Identifier: Apache-2.0
"""Box settings writes: approved here, made by the setup helper.

The apid worker cannot write root's config (its sandbox), and never should:
it hands each approved change to boxmunge-setupd (setup_lane) as one closed
operation. The approval binds `canonical_params` (secrets as keyed HMACs,
setup_lane.binding) and its plan carries the operation digest and the
settings version at approval time; the helper checks both before writing.
"""
from __future__ import annotations

from types import MappingProxyType
from typing import Any

from boxmunge import settings_files
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.setup_lane import client
from boxmunge.setup_lane.binding import bound, digest

LANE_OPERATIONS = MappingProxyType({
    "settings.set_offsite": "offsite.set", "settings.clear_offsite": "offsite.clear",
    "settings.set_alerts": "alerts.set", "settings.clear_alerts": "alerts.clear",
    "settings.set_alert_channel": "alerts.channel.set",
    "settings.clear_alert_channel": "alerts.channel.clear",
})
_CODES = MappingProxyType({
    "refused": ErrorCode.INVALID_PARAMS, "stale": ErrorCode.STALE_APPROVAL,
    "busy": ErrorCode.BUSY, "failed": ErrorCode.FAILED, "forbidden": ErrorCode.FORBIDDEN,
})


def canonical_params(params: dict[str, Any], paths, *, create: bool = False) -> dict[str, Any]:
    return bound(paths, params, create=create)


def current(paths) -> dict[str, Any]:
    """What a change would replace, as the approval text names it: the
    remote (an inline one only described), the alert user key, masked, and
    the list's alert channels as {name: type}."""
    from boxmunge.alert_channels import PUSHOVER, channels
    from boxmunge.config import load_config
    from boxmunge.notify import pushover_credentials
    from boxmunge.offsite_remote import is_inline, mask
    config = load_config(paths)
    remote = str(config.get("backup_remote") or "") or None
    if remote and is_inline(remote):
        remote = "an inline rclone connection string (not shown, as it can hold keys)"
    user_key, app_token = pushover_credentials(config)
    listed = {c.name: c.type for c in channels(config)[0] if c.type != PUSHOVER}
    return {"remote": remote, "alerts": mask(user_key) if user_key and app_token else None,
            "channels": listed}


def resolver(name: str):
    """The plan an approval for `name` carries, from its canonical params.
    The settings version binds what `current` names: if it changes, the
    helper refuses the approval as stale."""
    def plan(params: dict[str, Any], paths) -> dict[str, Any]:
        return {"version": 1, "state": digest(LANE_OPERATIONS[name], params),
                "targets": {"config_version": settings_files.version(paths),
                            "current": current(paths)}}
    return plan


def execute(name: str, params: dict[str, Any], ctx) -> dict[str, Any]:
    plan = ctx.plan or {}
    if not ctx.approving_credential or "config_version" not in plan.get("targets", {}):
        raise ActionError(ErrorCode.APPROVAL_REQUIRED,
                          "Box settings changes need a fresh passkey approval.")
    binding = {"approval": plan["state"], "config_version": plan["targets"]["config_version"]}
    try:
        result = client.call(LANE_OPERATIONS[name], params, binding)
    except client.LaneError as e:
        raise ActionError(_CODES.get(e.code, ErrorCode.UNAVAILABLE), e.message) from e
    if name in _CHANNEL_WRITES:
        _settle_status(ctx.paths, name, params["name"])
    return result


_CHANNEL_WRITES = frozenset({"settings.set_alert_channel", "settings.clear_alert_channel"})


def _settle_status(paths, name: str, channel: str) -> None:
    """The channel's last-attempt record after the helper changed it: the
    helper's sandbox cannot write state/, so the worker does. A set channel
    has just delivered its test alert; a cleared one has no record. The
    change itself is made, so a record that cannot be written is logged
    (health would show the old one) rather than reported as a failed change."""
    from datetime import datetime, timezone

    from boxmunge.alert_channels import status
    from boxmunge.log import log_error
    try:
        if name == "settings.set_alert_channel":
            status.record(paths, channel, at=datetime.now(timezone.utc), ok=True, reason=None)
        else:
            status.forget(paths, channel)
    except OSError as e:
        log_error("alerts", f"alert channel {channel} was changed, but its last-attempt record "
                  f"cannot be updated ({e}); health shows the old record until the next alert",
                  paths)
