# SPDX-License-Identifier: Apache-2.0
"""traffic.get (web traffic per project and box-wide, from Caddy's metrics)
and shield.get (the box's defences, counts only), from the process's one
shared watcher (boxmunge.traffic_shield). Addresses, countries and networks
are never here: they are the security view /v1/security/shield's."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.actions._common import PROJECT_PARAM, existing_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, INTEGER, NULLABLE_INTEGER, STRING, arr, enum, nullable, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP
from boxmunge.host_metrics.sampler import SamplerFailed

NULLABLE_NUMBER: dict[str, Any] = {"type": ["number", "null"]}
STATUS = obj({name: NULLABLE_INTEGER for name in ("2xx", "3xx", "4xx", "5xx")})
SUMMARY_FIELDS = {
    "requests": NULLABLE_INTEGER, "rps": NULLABLE_NUMBER, "status": STATUS,
    "bytes_out": NULLABLE_INTEGER, "p50_ms": NULLABLE_NUMBER, "p95_ms": NULLABLE_NUMBER,
    "covered_s": INTEGER,
}
POINT_FIELDS = {"requests": INTEGER, "5xx": INTEGER, "bytes_out": INTEGER}
POINT = obj({"at": TIMESTAMP, "covered_s": INTEGER, "box": obj(POINT_FIELDS),
             "projects": arr(obj({"project": STRING, **POINT_FIELDS}))})
WINDOW = obj({
    "window": enum("15m", "24h"), "seconds": INTEGER, "box": obj(SUMMARY_FIELDS),
    # A project's production hosts; its staging site's under staging (null while none is up).
    "projects": arr(obj({"project": STRING, **SUMMARY_FIELDS, "staging": nullable(obj(SUMMARY_FIELDS))})),
    "series": arr(POINT),
})
UNAVAILABLE = arr(obj({"source": STRING, "reason": STRING}))
TRAFFIC = obj({"step_s": INTEGER, "since": NULLABLE_TIMESTAMP, "windows": arr(WINDOW),
               "unavailable": UNAVAILABLE})
FIREWALL_SOURCE = obj({
    "packets_5m": NULLABLE_INTEGER, "bytes_5m": NULLABLE_INTEGER, "interval_s": NULLABLE_INTEGER,
    "per_min": NULLABLE_NUMBER, "packets_24h": NULLABLE_INTEGER, "bytes_24h": NULLABLE_INTEGER,
    "covered_s": INTEGER,
})
FIREWALL_DETAIL = obj({
    "as_of": NULLABLE_TIMESTAMP,
    "ports": nullable(obj({"logged": INTEGER, "unparsed": INTEGER,
                           "top": arr(obj({"proto": STRING, "port": NULLABLE_INTEGER, "count": INTEGER}))})),
    "bans": nullable(obj({"total": INTEGER, "top": arr(obj({
        "scenario": STRING, "origin": enum("crowdsec", "community", "lists", "manual", "other"),
        "label": STRING, "count": INTEGER}))})),
    "unavailable": arr(obj({"source": enum("ports", "bans"), "reason": STRING})),
})
FIREWALL = obj({"as_of": NULLABLE_TIMESTAMP, "ufw": FIREWALL_SOURCE, "crowdsec": FIREWALL_SOURCE,
                "unavailable": arr(obj({"source": enum("ufw", "crowdsec"), "reason": STRING})),
                "detail": FIREWALL_DETAIL})
SHIELD = obj({
    "checked_at": NULLABLE_TIMESTAMP,
    "bans": obj({"active": NULLABLE_INTEGER, "new_24h": NULLABLE_INTEGER, "alerts_24h": NULLABLE_INTEGER,
                  "capped": BOOLEAN}),
    "scenarios_24h": arr(obj({"scenario": STRING, "label": STRING, "alerts": INTEGER})),
    "passkey_failures": obj({"count_24h": NULLABLE_INTEGER, "since": NULLABLE_TIMESTAMP}),
    "firewall": FIREWALL,
    "unavailable": UNAVAILABLE,
})
_STOPPED = ("The traffic watcher stopped; it restarts within 30 seconds. "
            "Inspect the operational log if this repeats.")


def _read(read: Any) -> dict[str, Any]:
    try:
        return read()
    except SamplerFailed as e:
        # The detail is in the operational log; plugins get no host paths.
        raise ActionError(ErrorCode.FAILED, _STOPPED) from e


def only_project(data: dict[str, Any], keep: Any) -> dict[str, Any]:
    """*data* (traffic.get's shape) with only the project rows *keep* accepts."""
    def rows(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in items if keep(row["project"])]
    return {**data, "windows": [
        {**w, "projects": rows(w["projects"]),
         "series": [{**p, "projects": rows(p["projects"])} for p in w["series"]]}
        for w in data["windows"]]}


def _traffic_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    project = params.get("project")
    if project is not None:
        existing_project(ctx.paths, project)
    data = _read(ctx.host.traffic)
    return data if project is None else only_project(data, lambda name: name == project)


def _shield_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return _read(ctx.host.shield)


ACTIONS = (
    Action(
        name="traffic.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="Web traffic box-wide and per project over 15 min and 24 h: requests per second, "
                "status mix, bytes out and p50/p95 latency, from Caddy's metrics (10 s steps).",
        params=obj({"project": PROJECT_PARAM}, optional=("project",)),
        result=TRAFFIC, handler=_traffic_get,
    ),
    Action(
        name="shield.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="The box's defences in counts: active and new CrowdSec bans, the last day's top "
                "attack kinds in plain words, failed passkey sign-ins, and packets the firewall "
                "(UFW, CrowdSec's bans) dropped in the last 5 min and 24 h, with the most blocked ports "
                "and the bans by kind. No addresses.",
        params=obj({}),
        result=SHIELD, handler=_shield_get,
    ),
)
