# SPDX-License-Identifier: Apache-2.0
"""A new hold's configuration, applied at once rather than at the next run.

journald's MaxRetentionSec and CrowdSec's flush delete by age on their own,
continuously, so a hold that waited for the daily run would let them delete
what it is meant to keep. `hold start` therefore calls apply_hold_configs
with apply.bounds_lock held (so no run is half-way through meanwhile): the
held sources' configuration changes, and nothing else, are executed. No file
is removed or rotated and no other source is touched; the run's record is
not rewritten except to keep its list of changes whose service failed.

Ending a hold applies nothing: the configuration it set keeps more than the
setting asks, and the next run (daily, or `sudo boxmunge-server
retention-apply`) puts the setting's own back.
"""
from __future__ import annotations

import dataclasses
from datetime import datetime, timezone

from boxmunge import root_record
from boxmunge.config import ConfigError
from boxmunge.log_bounds.apply import (
    WHAT, HoldsUnreadable, Outcome, SourceResult, load_holds, plan_all, read_record,
    record_path, setting, unconfirmed,
)
from boxmunge.log_bounds.base import Layout
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.host import Host
from boxmunge.log_bounds.plan import Config, Limits, SourcePlan, execute, failure
from boxmunge.paths import BoxPaths


def apply_hold_configs(paths: BoxPaths, *, layout: Layout | None = None, host=None,
                       now: datetime | None = None) -> Outcome:
    """Execute the held sources' configuration changes; the caller holds
    apply.bounds_lock. Only held sources appear in the outcome."""
    layout = layout or Layout.box()
    host = host or Host()
    now = now or datetime.now(timezone.utc)
    try:
        age = setting(paths, alert=False)
        holds = load_holds(paths)
    except (ConfigError, HoldsUnreadable) as e:
        return Outcome(None, refused=str(e))
    horizon = None if age is None else Horizon(age, now)
    layout = dataclasses.replace(layout, unconfirmed=unconfirmed(paths))
    outcome = Outcome(None if horizon is None else horizon.label(),
                      cutoff=None if horizon is None else horizon.cutoff)
    attempted: set[str] = set()
    failed: dict[str, dict] = {}
    for result in plan_all(paths, layout, host, horizon, holds):
        if not result.plan.hold_ids:
            continue
        outcome.sources.append(result)
        configs = [a for a in result.plan.actions if isinstance(a, Config)]
        attempted.update(str(a.path) for a in configs)
        try:
            ex = execute(dataclasses.replace(result.plan, actions=configs), outcome.cutoff,
                         layout, Limits())
        except Exception as e:   # noqa: BLE001 -- reported; the other sources go on
            result.problems.append(failure(e))
            continue
        result.done = ex.done
        result.problems += ex.problems
        failed.update({path: {"sha": entry["sha"], "error": entry["error"],
                              "at": now.isoformat()}
                       for path, entry in ex.failed_configs.items()})
    try:
        _keep_failures(paths, attempted, failed)
    except (OSError, root_record.RecordError) as e:
        outcome.sources.append(SourceResult(SourcePlan("record"), problems=[
            f"the failed change was not recorded for the next run to retry: {e}"]))
    return outcome


def _keep_failures(paths: BoxPaths, attempted: set[str], failed: dict[str, dict]) -> None:
    """The run's record keeps its own entries; those for the files attempted
    here are replaced by this attempt's. Nothing is written when there is no
    record yet and nothing failed."""
    record = read_record(paths)
    earlier = record.get("failed_changes") or {}
    kept = {p: e for p, e in earlier.items() if p not in attempted}
    if not record and not failed:
        return
    if {**kept, **failed} == earlier and record:
        return
    root_record.write_json(paths, record_path(paths),
                           {**record, "failed_changes": {**kept, **failed}}, WHAT)
