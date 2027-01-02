# SPDX-License-Identifier: Apache-2.0
"""metrics.get: live CPU, memory, network and disk samples, box-wide and per
project, from the process's one shared sampler (boxmunge.host_metrics)."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.actions._common import PROJECT_PARAM, existing_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import INTEGER, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP, TIMESTAMP
from boxmunge.host_metrics.samples import BOX_METRICS
from boxmunge.host_metrics.sampler import INTERVAL, WINDOW, SamplerFailed

MAX_SAMPLES = round(WINDOW / INTERVAL)
DEFAULT_LIMIT = 150
# Project rows per answer, whatever limit asks for, a running staging copy
# counting as a row of its own: at the worst row size (~400 bytes: a
# 63-character name, every reason) about 4 MiB, half the host API's 8 MiB
# response cap. Older samples are left out to fit.
MAX_PROJECT_ROWS = 10_000
NULLABLE_NUMBER: dict[str, Any] = {"type": ["number", "null"]}

BOX_SAMPLE = obj({
    "cpu_pct": NULLABLE_NUMBER, "mem_used_bytes": NULLABLE_INTEGER, "mem_total_bytes": NULLABLE_INTEGER,
    "net_rx_bytes_per_s": NULLABLE_INTEGER, "net_tx_bytes_per_s": NULLABLE_INTEGER,
    "disk_read_bytes_per_s": NULLABLE_INTEGER, "disk_write_bytes_per_s": NULLABLE_INTEGER,
    "disk_used_bytes": NULLABLE_INTEGER, "disk_total_bytes": NULLABLE_INTEGER,
})
PART_FIELDS = {
    "containers": INTEGER, "cpu_pct": NULLABLE_NUMBER, "mem_bytes": NULLABLE_INTEGER,
    "net_rx_bytes_per_s": NULLABLE_INTEGER, "net_tx_bytes_per_s": NULLABLE_INTEGER,
    "disk_read_bytes_per_s": NULLABLE_INTEGER, "disk_write_bytes_per_s": NULLABLE_INTEGER,
    "unavailable": NULLABLE_STRING,
}
# A project's production figures, and its staging copy's nested (null while
# no staging container runs): one project, never two rows.
PROJECT_SAMPLE = obj({"project": STRING, **PART_FIELDS, "staging": nullable(obj(PART_FIELDS))})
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
        data = ctx.host.metrics(after=params.get("after"), limit=params.get("limit", DEFAULT_LIMIT))
    except SamplerFailed as e:
        # The detail is in the operational log; plugins get no host paths.
        raise ActionError(ErrorCode.FAILED, "The metrics sampler stopped; it restarts on its own, "
                                            "after 30 seconds at first and up to 10 minutes if it "
                                            "keeps failing. Inspect the operational log.") from e
    samples = data["samples"]
    if project is not None:
        samples = [{**s, "projects": [r for r in s["projects"] if r["project"] == project]} for s in samples]
    rows = sum(1 + (r["staging"] is not None) for r in samples[-1]["projects"]) if samples else 0
    if rows:
        samples = samples[-max(1, MAX_PROJECT_ROWS // rows):]
    return {**data, "samples": samples}


ACTIONS = (
    Action(
        name="metrics.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="Live CPU, memory, network and disk samples, box-wide and per project "
                "(its staging copy nested under staging), from one shared sampler "
                "(2 s interval, 15 min of history).",
        params=obj({
            "project": PROJECT_PARAM,
            "after": {"type": "integer", "minimum": 0,
                      "description": "Only samples with a greater seq."},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_SAMPLES,
                      "description": f"Only the newest this many samples. Default {DEFAULT_LIMIT}; "
                                     "fewer when the box has very many projects."},
        }, optional=("project", "after", "limit")),
        result=METRICS, handler=_metrics_get,
    ),
)
