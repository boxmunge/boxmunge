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
})
_CODES = MappingProxyType({
    "refused": ErrorCode.INVALID_PARAMS, "stale": ErrorCode.STALE_APPROVAL,
    "busy": ErrorCode.BUSY, "failed": ErrorCode.FAILED, "forbidden": ErrorCode.FORBIDDEN,
})


def canonical_params(params: dict[str, Any], paths, *, create: bool = False) -> dict[str, Any]:
    return bound(paths, params, create=create)


def resolver(name: str):
    """The plan an approval for `name` carries, from its canonical params."""
    def plan(params: dict[str, Any], paths) -> dict[str, Any]:
        return {"version": 1, "state": digest(LANE_OPERATIONS[name], params),
                "targets": {"config_version": settings_files.version(paths)}}
    return plan


def execute(name: str, params: dict[str, Any], ctx) -> dict[str, Any]:
    plan = ctx.plan or {}
    if not ctx.approving_credential or "config_version" not in plan.get("targets", {}):
        raise ActionError(ErrorCode.APPROVAL_REQUIRED,
                          "Box settings changes need a fresh passkey approval.")
    binding = {"approval": plan["state"], "config_version": plan["targets"]["config_version"]}
    try:
        return client.call(LANE_OPERATIONS[name], params, binding)
    except client.LaneError as e:
        raise ActionError(_CODES.get(e.code, ErrorCode.UNAVAILABLE), e.message) from e
