# SPDX-License-Identifier: Apache-2.0
"""One run of `retention-apply`: plan every source, then (unless a dry run)
execute each plan and keep root's record of the run.

A dry run reads only: no lock, no log line, no record, no alert, no write,
removal, restart or signal. A real run executes exactly the plans a dry run
would print (plan.execute), so the two cannot drift apart.

Each source stands alone: one that cannot be bounded (its config missing,
unparsable, or someone else's) is reported and the run goes on with the
rest, because refusing them all would keep visitor data past the bound in
every source for one source's fault. The run then exits 1, so the timer's
unit fails, and the record carries the problems for the `retention-bounds`
health check.

A wrong `logging.max_age` refuses the whole run (a real run also has
host_config_alert tell the operator): it is never taken for unset. So does a
preservation holds record that cannot be read (load_holds): it is never taken
for "no holds". A real run reads the holds under its lock.

The record (upgrade-root/log-bounds.json, root's alone) holds the setting
applied, when, and the problems. With the setting unset and nothing to
revert, a run writes nothing at all.
"""
from __future__ import annotations

import dataclasses
import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from boxmunge import root_record
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.host_config_alert import load_for_job
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_error, log_operation
from boxmunge.log_bounds import (
    auditd, boxmunge_logs, crowdsec_db, docker_json, files, journald, text_logs,
)
from boxmunge.log_bounds.base import BoundsError, Layout
from boxmunge.holds.api import HoldSet, HoldStateError
from boxmunge.holds.offsite_mirror import refresh
from boxmunge.log_bounds.holding import hold_back, holding
from boxmunge.log_bounds.horizon import Horizon
from boxmunge.log_bounds.host import Host
from boxmunge.log_bounds.plan import (
    Limits, Remove, SourcePlan, execute, failure, preview_key, text_sha,
)
from boxmunge.paths import BoxPaths
from boxmunge.retention_config import parse_age

COMPONENT = "log-retention"
SETTING = "logging.max_age"
WHAT = "the log retention record"

# (source, planner(layout, host, horizon, paths, held, holds)), in the order run;
# `held`: a box preservation hold keeps the source (holding.py); `holds`: all
# open holds, for the sources a project hold can keep in part (docker_json).
# The json-file logs come before CrowdSec, whose restart reattaches it to
# Caddy's log through dockerd: the large first blanking is done by then.
SOURCES = (
    (journald.SOURCE, lambda layout, host, horizon, paths, held, holds:
        journald.plan(layout, host, horizon, held)),
    (docker_json.CADDY_SOURCE, lambda layout, host, horizon, paths, held, holds:
        docker_json.plan_caddy(layout, host, horizon, paths, holds)),
    (docker_json.CONTAINERS_SOURCE, lambda layout, host, horizon, paths, held, holds:
        docker_json.plan_containers(layout, host, horizon, paths, holds)),
    (crowdsec_db.SOURCE, lambda layout, host, horizon, paths, held, holds:
        crowdsec_db.plan(layout, host, horizon, held)),
    ("crowdsec logs", lambda layout, host, horizon, paths, held, holds:
        text_logs.crowdsec(layout, host, horizon)),
    ("fail2ban log", lambda layout, host, horizon, paths, held, holds:
        text_logs.fail2ban(layout, host, horizon)),
    (auditd.SOURCE, lambda layout, host, horizon, paths, held, holds:
        auditd.plan(layout, host, horizon, held)),
    (boxmunge_logs.SOURCE, lambda layout, host, horizon, paths, held, holds:
        boxmunge_logs.plan(paths, horizon)),
)


def record_path(paths: BoxPaths):
    return paths.upgrade_root / "log-bounds.json"


def lock_path(paths: BoxPaths):
    return paths.upgrade_root / "log-bounds.lock"


@dataclass
class SourceResult:
    plan: SourcePlan
    done: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    removed: int = 0
    blanked: int = 0          # json-file lines blanked in place
    gone: int = 0             # planned, but moved or removed by something else first
    not_attempted: int = 0    # planned, but the source stopped at a failure first
    new_since_preview: int = 0
    hold_failed: int = 0      # planned, but replaced since (reported as a problem)


@dataclass
class Outcome:
    max_age: str | None
    dry_run: bool = False
    cutoff: float | None = None
    purge: bool = False
    sources: list[SourceResult] = field(default_factory=list)
    refused: str | None = None
    mirror_problem: str | None = None   # offsite_mirror.refresh's

    @property
    def problems(self) -> list[str]:
        return ([f"{r.plan.source}: {p}" for r in self.sources for p in r.problems]
                + ([f"off-site holds: {self.mirror_problem}"] if self.mirror_problem else []))

    @property
    def warnings(self) -> list[str]:
        """Standing conditions (SourcePlan.warnings): reported, never a failure."""
        return [f"{r.plan.source}: {w}" for r in self.sources for w in r.plan.warnings]

    @property
    def planned_removals(self) -> int:
        return sum(1 for r in self.sources for a in r.plan.actions if isinstance(a, Remove))

    @property
    def removed(self) -> int:
        return sum(r.removed for r in self.sources)

    @property
    def blanked(self) -> int:
        return sum(r.blanked for r in self.sources)

    @property
    def already_gone(self) -> int:
        return sum(r.gone for r in self.sources)

    @property
    def removal_idents(self) -> frozenset[tuple]:
        return frozenset(preview_key(a) for r in self.sources for a in r.plan.actions
                         if isinstance(a, Remove))

    @property
    def hold_failed(self) -> int:
        return sum(r.hold_failed for r in self.sources)

    @property
    def not_attempted(self) -> int:
        return sum(r.not_attempted for r in self.sources)

    @property
    def new_since_preview(self) -> int:
        return sum(r.new_since_preview for r in self.sources)

    @property
    def changed(self) -> bool:
        return any(r.done for r in self.sources)

    @property
    def planned(self) -> bool:
        return any(r.plan.actions for r in self.sources)

    @property
    def ok(self) -> bool:
        return self.refused is None and not self.problems


def setting(paths: BoxPaths, *, alert: bool = True) -> timedelta | None:
    """`logging.max_age`, checked. Raises ConfigError when it is wrong (with
    `alert`, host_config_alert has told the operator)."""
    config = (load_for_job(paths, COMPONENT, reads=(SETTING,)) if alert
              else load_config(paths, reads=(SETTING,)))
    value = config["logging"].get("max_age")
    return None if value is None else parse_age(value)


def load_holds(paths: BoxPaths) -> HoldSet:
    """The open preservation holds. Raises HoldsUnreadable (nothing may be
    pruned) for a record that cannot be read or trusted."""
    try:
        return HoldSet.load(paths)
    except (HoldStateError, OSError) as e:
        raise HoldsUnreadable(
            f"the preservation holds record cannot be read ({e}), so nothing is pruned, "
            f"rotated or reconfigured until it can: `sudo boxmunge-server hold list` shows "
            f"the problem") from e


class HoldsUnreadable(Exception):
    pass


def plan_all(paths: BoxPaths, layout: Layout, host, horizon: Horizon | None,
             holds: HoldSet) -> list[SourceResult]:
    results = []
    for name, planner in SOURCES:
        ids = holding(holds, name)   # kept on a failure too: a held source's problem is
        try:                         # its hold's (hold_apply reports it)
            plan = planner(layout, host, horizon, paths, bool(ids), holds)
            hold_back(plan, ids)
            results.append(SourceResult(plan))
        except Exception as e:   # one source's failure never stops the others
            results.append(SourceResult(SourcePlan(name, hold_ids=ids), problems=[failure(e)]))
    for result in results:
        result.problems = list(result.plan.problems) + result.problems
    return results


def run(paths: BoxPaths, *, dry_run: bool = False, purge: bool = False,
        only: frozenset[tuple] | None = None, layout: Layout | None = None,
        host=None, now: datetime | None = None) -> Outcome:
    """_run; a real run first rewrites off-site expiry's mirror of the holds
    (offsite_mirror.refresh), whatever logging.max_age says, so it never
    goes stale while the daily job runs."""
    mirror_problem = None if dry_run else refresh(paths)
    if mirror_problem:
        log_error(COMPONENT, mirror_problem, paths)
    outcome = _run(paths, dry_run=dry_run, purge=purge, only=only, layout=layout, host=host,
                   now=now)
    outcome.mirror_problem = mirror_problem
    return outcome


def _run(paths: BoxPaths, *, dry_run: bool, purge: bool, only: frozenset[tuple] | None,
         layout: Layout | None, host, now: datetime | None) -> Outcome:
    """`purge` (--purge-now: the operator's, confirmed and audited by the
    command; never the timer's) removes files that merely span the cutoff;
    `only` limits removals to the files its preview listed."""
    layout = layout or Layout.box()
    host = host or Host()
    now = now or datetime.now(timezone.utc)
    try:
        age = setting(paths, alert=not dry_run)
    except ConfigError as e:
        if not dry_run:
            log_error(COMPONENT, f"not applied: {e}", paths)
        return Outcome(None, dry_run, refused=str(e))
    if purge and age is None:
        return Outcome(None, dry_run, refused="--purge-now needs logging.max_age set")
    horizon = None if age is None else Horizon(age, now, purge=purge)
    layout = dataclasses.replace(layout, unconfirmed=unconfirmed(paths))
    outcome = Outcome(None if horizon is None else horizon.label(), dry_run,
                      None if horizon is None else horizon.cutoff, purge=purge)
    if dry_run:
        try:
            outcome.sources = plan_all(paths, layout, host, horizon, load_holds(paths))
        except HoldsUnreadable as e:
            outcome.refused = str(e)
        return outcome
    if horizon is None and not _revert_needed(paths, layout, host):
        return outcome           # unset, and nothing of boxmunge's to revert: touch nothing
    try:
        with bounds_lock(paths):
            _locked(paths, layout, host, now, horizon, outcome, only)
    except LockUnavailable as e:
        outcome.refused = str(e)
    return outcome


class LockUnavailable(Exception):
    pass


@contextmanager
def bounds_lock(paths: BoxPaths, waiting=None) -> Iterator[None]:
    """The run's lock: one run (or hold change, hold_cmd) at a time. Raises
    LockUnavailable when it cannot be opened. `waiting()` is called once
    when another holds it, before waiting for it."""
    try:
        fd = open_root_lock(paths, lock_path(paths))
    except OSError as e:
        raise LockUnavailable(f"cannot take {lock_path(paths)}: {e}") from e
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if waiting is not None:
                waiting()
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _revert_needed(paths: BoxPaths, layout: Layout, host) -> bool:
    """Unset: whether a plan has anything to do, or a record to clear. Any
    doubt (a problem planning, a record that cannot be read) says yes."""
    try:
        results = plan_all(paths, layout, host, None, load_holds(paths))
    except HoldsUnreadable:
        return True              # the locked run refuses, loudly
    if any(r.plan.actions or r.problems for r in results):
        return True
    try:
        return bool(root_record.dir_ok(paths, create=False, what=WHAT)
                    and os.path.lexists(record_path(paths)))
    except (OSError, root_record.RecordError):
        return True


def _locked(paths: BoxPaths, layout: Layout, host, now: datetime,
            horizon: Horizon | None, outcome: Outcome,
            only: frozenset[tuple] | None) -> None:
    """Execute every source's plan; the record and the log are written
    whatever happens on the way."""
    previous = _previous_failures(paths, now)
    failed: dict[str, dict] = {}
    try:
        # Read under the lock: a hold started meanwhile waits for this run (hold_cmd).
        holds = load_holds(paths)
    except HoldsUnreadable as e:
        outcome.refused = str(e)
        log_error(COMPONENT, f"not applied: {e}", paths)
        return
    try:
        if horizon is not None:
            # Also archives boxmunge.log's active file if it is from an earlier day.
            log_operation(COMPONENT, f"applying {SETTING} {outcome.max_age}", paths)
        outcome.sources = plan_all(paths, layout, host, horizon, holds)
        limits = Limits(only, previous if unattended() else {})
        for result in outcome.sources:
            try:
                ex = execute(result.plan, outcome.cutoff, layout, limits)
            except Exception as e:   # noqa: BLE001 -- the rest, the record and the log go on
                result.problems.append(failure(e))
                continue
            result.done, result.removed, result.gone = ex.done, ex.removed, ex.gone
            result.blanked = ex.blanked
            result.not_attempted, result.new_since_preview = (ex.not_attempted,
                                                              ex.new_since_preview)
            result.hold_failed = ex.hold_failed
            result.problems += ex.problems
            for path, entry in ex.failed_configs.items():
                # A real attempt starts the week again; a skip leaves it as it was.
                failed[path] = ({"sha": entry["sha"], "error": entry["error"],
                                 "at": now.isoformat()} if entry["attempted"]
                                else previous[path])
    finally:
        try:
            _record(paths, outcome, now, failed)
        except (OSError, root_record.RecordError) as e:
            outcome.sources.append(SourceResult(SourcePlan("record"), problems=[
                f"the run's record was not written, so health cannot see this run: {e}"]))
        if outcome.changed:
            log_operation(COMPONENT, "; ".join(f"{r.plan.source}: {d}"
                                               for r in outcome.sources for d in r.done), paths)
        for problem in outcome.problems:
            log_error(COMPONENT, problem, paths)
        for warning in outcome.warnings:
            log_operation(COMPONENT, f"warning: {warning}", paths)


def unconfirmed(paths: BoxPaths) -> frozenset[str]:
    """Managed files that still hold, byte for byte, a change whose service
    failed on it and which could not be put back: the next run must retry
    (or, by the week rule, hold back) their service, though they already read
    as wanted. A record that cannot be read gives none (health reports it)."""
    try:
        entries = (read_record(paths).get("failed_changes") or {}).items()
    except (OSError, root_record.RecordError):
        return frozenset()
    found = set()
    for path, entry in entries:
        try:
            if text_sha(files.read_config(Path(path))) == entry.get("sha"):
                found.add(path)
        except BoundsError:
            continue
    return frozenset(found)


def unattended() -> bool:
    """The daily timer's run (its unit sets this): a change that failed is not retried
    for RETRY_AFTER; a run by hand always retries."""
    return os.environ.get("BOXMUNGE_RETENTION_UNATTENDED") == "1"


RETRY_AFTER = timedelta(days=7)


def _previous_failures(paths: BoxPaths, now: datetime) -> dict[str, dict]:
    """The changes that failed at earlier runs, still within RETRY_AFTER."""
    try:
        record = read_record(paths)
    except (OSError, root_record.RecordError):
        return {}
    out = {}
    for path, entry in (record.get("failed_changes") or {}).items():
        try:
            at = datetime.fromisoformat(entry["at"])
        except (KeyError, TypeError, ValueError):
            continue
        if now - at < RETRY_AFTER:
            out[path] = entry
    return out


def _record(paths: BoxPaths, outcome: Outcome, now: datetime,
            failed: dict[str, dict]) -> None:
    path = record_path(paths)
    exists = root_record.dir_ok(paths, create=False, what=WHAT) and os.path.lexists(path)
    if outcome.max_age is None and not outcome.changed and not outcome.problems and not failed:
        if exists:
            unlink_nofollow(path)    # unset and nothing left of an earlier setting
        return
    root_record.write_json(paths, path, {"max_age": outcome.max_age, "ran_at": now.isoformat(),
                                         "problems": outcome.problems,
                                         "warnings": outcome.warnings,
                                         "failed_changes": failed}, WHAT)


def read_record(paths: BoxPaths) -> dict:
    """The last run's record ({} when none). Raises RecordError or PermissionError."""
    return root_record.read_json(paths, record_path(paths), WHAT)
