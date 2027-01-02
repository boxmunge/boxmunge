# SPDX-License-Identifier: Apache-2.0
"""usage.get: each project's share of the box's CPU time and web traffic over
24 h, 7 d or 30 d, from the API worker's persisted usage history
(boxmunge.host_metrics.usage_history). Totals, not rates: a pie of shares
divides each row by the section's sum. One row per project environment
(`env` production or staging) that has figures; staging is part of its
project, so whoever may see a project sees both. Only registered projects
are listed; any other recorded project (deleted, say) counts in the
section's other."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import INTEGER, NULLABLE_INTEGER, STRING, arr, enum, obj
from boxmunge.api.timefmt import TIMESTAMP
from boxmunge.domain_index import ENVIRONMENTS
from boxmunge.host_metrics.usage_history import WINDOWS

NUMBER: dict[str, Any] = {"type": "number", "minimum": 0}
COUNT: dict[str, Any] = {"type": "integer", "minimum": 0}
CPU = obj({
    "projects": arr(obj({"project": STRING, "env": enum(*ENVIRONMENTS), "cpu_seconds": NUMBER})),
    "other_seconds": NUMBER, "total_busy_seconds": NUMBER, "cpus": NULLABLE_INTEGER, "covered_s": INTEGER,
})
TRAFFIC = obj({
    "projects": arr(obj({"project": STRING, "env": enum(*ENVIRONMENTS), "requests": COUNT, "bytes_out": COUNT})),
    "platform_requests": COUNT, "platform_bytes_out": COUNT,
    "other_requests": COUNT, "other_bytes_out": COUNT, "covered_s": INTEGER,
})
USAGE = obj({"window": enum(*WINDOWS), "since": TIMESTAMP, "covered_s": INTEGER, "cpu": CPU, "traffic": TRAFFIC})


def only_projects(data: dict[str, Any], keep: Callable[[str], bool]) -> dict[str, Any]:
    """*data* (usage.get's shape) listing only the projects *keep* accepts;
    the rest count in each section's other."""
    cpu, traffic = data["cpu"], data["traffic"]
    dropped_cpu = [r for r in cpu["projects"] if not keep(r["project"])]
    dropped_web = [r for r in traffic["projects"] if not keep(r["project"])]
    return {**data,
            "cpu": {**cpu, "projects": [r for r in cpu["projects"] if keep(r["project"])],
                    "other_seconds": round(cpu["other_seconds"] + sum(r["cpu_seconds"] for r in dropped_cpu), 3)},
            "traffic": {**traffic, "projects": [r for r in traffic["projects"] if keep(r["project"])],
                        "other_requests": traffic["other_requests"] + sum(r["requests"] for r in dropped_web),
                        "other_bytes_out": traffic["other_bytes_out"] + sum(r["bytes_out"] for r in dropped_web)}}


def _usage_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    from boxmunge.project_registry import ProjectRegistryError, load_registered_projects
    try:
        registered = load_registered_projects(ctx.paths)
    except ProjectRegistryError as e:
        raise ActionError(ErrorCode.FAILED, "The project registry cannot be read, so usage cannot be "
                                            "listed per project. Run boxmunge doctor.") from e
    from boxmunge.host_metrics.usage_feed import UsageNotSavedYet, UsageUnavailable
    try:
        data = ctx.host.usage(params["window"])
    except UsageNotSavedYet as e:
        raise ActionError(ErrorCode.UNAVAILABLE, "No usage has been saved yet. The API worker records it "
                                                 "and saves the first history shortly after it starts.") from e
    except UsageUnavailable as e:
        # The detail (with host paths) is in the operational log.
        raise ActionError(ErrorCode.UNAVAILABLE, "The saved usage history cannot be read here: it is "
                                                 "recorded by the API worker, which serves dashboards. "
                                                 "Inspect the operational log.") from e
    return only_projects(data, registered.__contains__)


ACTIONS = (
    Action(
        name="usage.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="Each project's CPU seconds and web requests and bytes out over 24 h, 7 d or 30 d, "
                "per environment (production, staging), with the rest of the box's, for "
                "share-of-box charts (persisted across restarts).",
        params=obj({"window": {**enum(*WINDOWS), "description": "24h, 7d or 30d."}}),
        result=USAGE, handler=_usage_get,
    ),
)
