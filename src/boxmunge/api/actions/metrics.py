# SPDX-License-Identifier: Apache-2.0
"""metrics.get: live CPU, memory, network and disk samples, box-wide and per
project, from the process's one shared sampler (boxmunge.host_metrics)."""
from __future__ import annotations

from typing import Any

from boxmunge.api.actions._common import PROJECT_PARAM, existing_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import INTEGER, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP
from boxmunge.host_metrics.samples import BOX_METRICS
from boxmunge.host_metrics.sampler import INTERVAL, WINDOW, SamplerFailed

MAX_SAMPLES = round(WINDOW / INTERVAL)
NULLABLE_NUMBER: dict[str, Any] = {"type": ["number", "null"]}

BOX_SAMPLE = obj({
    "cpu_pct": NULLABLE_NUMBER, "mem_used_bytes": NULLABLE_INTEGER, "mem_total_bytes": NULLABLE_INTEGER,
    "net_rx_bytes_per_s": NULLABLE_INTEGER, "net_tx_bytes_per_s": NULLABLE_INTEGER,
    "disk_read_bytes_per_s": NULLABLE_INTEGER, "disk_write_bytes_per_s": NULLABLE_INTEGER,
    "disk_used_bytes": NULLABLE_INTEGER, "disk_total_bytes": NULLABLE_INTEGER,
})
PROJECT_SAMPLE = obj({
    "project": STRING, "containers": INTEGER, "cpu_pct": NULLABLE_NUMBER, "mem_bytes": NULLABLE_INTEGER,
    "net_rx_bytes_per_s": NULLABLE_INTEGER, "net_tx_bytes_per_s": NULLABLE_INTEGER,
    "disk_read_bytes_per_s": NULLABLE_INTEGER, "disk_write_bytes_per_s": NULLABLE_INTEGER,
    "unavailable": NULLABLE_STRING,
})
SAMPLE = obj({
    "seq": INTEGER, "at": TIMESTAMP, "box": BOX_SAMPLE, "projects": arr(PROJECT_SAMPLE),
    "unavailable": arr(obj({"metric": enum(*BOX_METRICS, "projects"), "reason": STRING})),
})
METRICS = obj({
    "interval_s": INTEGER, "window_s": INTEGER, "since": NULLABLE_TIMESTAMP,
    "cpus": NULLABLE_INTEGER, "samples": arr(SAMPLE),
})


def _metrics_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    project = params.get("project")
    if project is not None:
        existing_project(ctx.paths, project)
    try:
        data = ctx.host.metrics(after=params.get("after"), limit=params.get("limit"))
    except SamplerFailed as e:
        raise ActionError(ErrorCode.FAILED, f"The metrics sampler stopped ({e}); it restarts on the "
                                            "next read. Inspect the operational log if this repeats.") from e
    if project is not None:
        data = {**data, "samples": [{**s, "projects": [r for r in s["projects"] if r["project"] == project]}
                                    for s in data["samples"]]}
    return data


ACTIONS = (
    Action(
        name="metrics.get", tier=Tier.OBSERVE,
        summary="Live CPU, memory, network and disk samples, box-wide and per project, "
                "from one shared sampler (2 s interval, 15 min of history).",
        params=obj({
            "project": PROJECT_PARAM,
            "after": {"type": "integer", "minimum": 0,
                      "description": "Only samples with a greater seq."},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SAMPLES,
                      "description": f"Only the newest this many samples. Default all ({MAX_SAMPLES})."},
        }, optional=("project", "after", "limit")),
        result=METRICS, handler=_metrics_get,
    ),
)
