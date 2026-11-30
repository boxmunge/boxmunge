# SPDX-License-Identifier: Apache-2.0
"""Observe actions over the supply chain: supply_chain.summary (Caddy and
every project) and supply_chain.project (one project), each service with
its protection tier, approved digest and soak state."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.api.actions._common import NO_PARAMS, PROJECT_PARAM, deployed_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP
from boxmunge.config import ConfigError
from boxmunge.manifest import ManifestError
from boxmunge.supply_chain.ledger import HOWS
from boxmunge.supply_chain.views import TIERS, fleet_view, project_view

TIER = enum(*TIERS)

SERVICE_TIER = obj({
    "service": STRING,
    "ref": NULLABLE_STRING,
    "tier": TIER,
    "why": STRING,
    "soak": enum("none", "soaking", "pending"),
    # When a soaking digest may apply; a time already past has soaked.
    "clears_at": NULLABLE_TIMESTAMP,
    "floating_tag": BOOLEAN,
    "approved_digest": NULLABLE_STRING,
    "approved_how": nullable(enum(*HOWS)),
    "base_tiers": arr(obj({"ref": STRING, "tier": TIER})),
})

TARGET = obj({"target": STRING, "services": arr(SERVICE_TIER)})

TIER_COUNTS = obj({tier: INTEGER for tier in TIERS})

SUMMARY = obj({
    "targets": arr(TARGET),
    "counts": TIER_COUNTS,
    # A null target is a box-wide file (the project registry), which the error names.
    "unreadable": arr(obj({"target": NULLABLE_STRING, "error": STRING})),
})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _summary(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    try:
        return fleet_view(ctx.paths, _now())
    except ConfigError as e:
        raise ActionError(ErrorCode.FAILED, str(e)) from e


def _project(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    name = params["project"]
    deployed_project(ctx.paths, name)
    try:
        return project_view(ctx.paths, name, _now())
    except (ConfigError, ManifestError) as e:
        raise ActionError(ErrorCode.FAILED, str(e)) from e


# cli and mcp are set when the supply-chain command is registered (S6 Task 17).
ACTIONS = (
    Action(
        name="supply_chain.summary", tier=Tier.OBSERVE,
        summary="Each service of Caddy and every project with its protection tier, approved "
                "digest and soak state; tier counts.",
        params=NO_PARAMS, result=SUMMARY, handler=_summary,
    ),
    Action(
        name="supply_chain.project", tier=Tier.OBSERVE,
        summary="One project's services with their protection tier, approved digest and "
                "soak state.",
        params=obj({"project": PROJECT_PARAM}), result=TARGET, handler=_project,
    ),
)
