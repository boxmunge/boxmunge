# SPDX-License-Identifier: Apache-2.0
"""boxmunge container-update — daily container patch orchestrator."""

import fcntl
import os
import sys
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from boxmunge.base_pulls import remove_unused
from boxmunge.commands.autofix_nightly import (
    after_update, describe, nightly_digest, send_digest_after_error, window_end,
)
from boxmunge.config import ConfigError
from boxmunge.cve.alerting import send_alerts
from boxmunge.host_config_alert import load_for_job
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.commands.rebuild_bases import rebuild_after_update
from boxmunge.container_update import (
    SKIPPED_LOCKED, SKIPPED_MONITOR_STOPPED, lock_skipped, update_target_locked,
)
from boxmunge.container_update_targets import UpdateTarget, build_targets
from boxmunge.fileutil import LockError, project_lock
from boxmunge.lifecycle import BlockReason, is_blocked
from boxmunge.lock_file import open_root_lock
from boxmunge.log import log_operation, log_error, log_warning
from boxmunge.notify import notify
from boxmunge.old_build_cache import prune_old_build_cache
from boxmunge.pause import pause_incomplete
from boxmunge.paths import BoxPaths
from boxmunge.plugin_overlay import PLUGIN_SERVICE
from boxmunge.state import StateError
from boxmunge.supply_chain import trust_notices
from boxmunge.supply_chain.plugin_release import plugin_releases, reconcile_plugin_ledger
from boxmunge.supply_chain.nightly_notice import TargetOutcome, digest_alert, trust_alert


def _dry_run_target(paths: BoxPaths, target: UpdateTarget) -> dict[str, Any]:
    """The gate's plan for this target, with nothing pulled, recorded or
    recreated: status 'would_change' (with the digests in
    `current_digests`), 'no_change' or 'failed' (a probe failure or digest
    drift, as a real run would record it). A service not yet identified is
    not pulled to identify it; the plan says so."""
    from boxmunge.container_update import UpdateError, plan, target_context
    from boxmunge.container_update_apply import approved_digests
    from boxmunge.deployed_inventory import InventoryError
    from boxmunge.docker import DockerError
    from boxmunge.state import StateError
    from boxmunge.supply_chain.gate import blocking, to_apply
    result: dict[str, Any] = {"name": target.name, "previous_digests": {},
                              "current_digests": {}, "plan": ()}
    try:
        ctx = target_context(paths, target)
        result["previous_digests"] = result["current_digests"] = \
            approved_digests(ctx.ledger, ctx.services)
        _, steps = plan(paths, target, ctx, dry_run=True) if ctx.services else (None, ())
    except (InventoryError, UpdateError, StateError, DockerError) as e:
        return {**result, "status": "failed", "reason": f"inventory_failed: {e}"}
    result["plan"] = steps
    for step in steps:
        print(f"{target.name}/{step.service}: {step.kind.value}: {step.detail}")
    blocked = blocking(steps)
    if blocked is not None:
        return {**result, "status": "failed", "reason": blocked}
    changes = to_apply(steps)
    if changes:
        return {**result, "status": "would_change",
                "current_digests": {s: d for s, (d, _) in changes.items()}}
    return {**result, "status": "no_change"}


def _send_summary_alert(paths: BoxPaths, results: list[dict[str, Any]]) -> None:
    """Send a single Pushover alert summarizing failed targets.

    Pushover is the operator's only out-of-band signal; ``notify`` logs
    any non-delivery so it surfaces in the log and the next health run.
    """
    failed = [r for r in results if r["status"] == "failed"]
    if not failed:
        return
    names = ", ".join(r["name"] for r in failed)
    details = "; ".join(f"{r['name']}: {r.get('reason', 'failed')}" for r in failed)
    notify(
        paths, "boxmunge container-update FAILURES",
        f"Failed targets: {names}\n\n{details}",
        component="container-update",
    )


def _send_digest(paths: BoxPaths, results: list[dict[str, Any]]) -> None:
    """The quiet "Supply chain tonight" digest of what the gate did."""
    # Only a real run's results (container_update._new_result) carry
    # `applied`: a paused project's plan is a dry run, which records no
    # first sight, so its soaking times would be guesses. A build-only
    # project has no plan, only its bases' notes (commands/rebuild_bases).
    outcomes = [TargetOutcome(r["name"], tuple(r["plan"]), tuple(r["applied"]),
                              tuple(r["notes"]))
                for r in results if "applied" in r and (r["plan"] or r["notes"])]
    alert = digest_alert(outcomes)
    if alert is not None:
        send_alerts((alert,), paths)


def _send_trust_notices(paths: BoxPaths) -> None:
    """Tell the operator of every project trust and untrust not yet told
    (supply_chain.trust_notices), on every real run, container updates on or
    off: a trust's notice is what makes an agent's trust visible. It is
    fault-isolated both ways: a failure here is logged and reported, never
    aborts the run, and nothing in the run can skip it. The events a
    delivered push carried are then removed; if that removal fails they stay
    pending and are sent again next run (at least once, never lost)."""
    try:
        told = trust_notices.pending(paths)
        lines = [n.line() for n in told]
    except Exception as e:  # noqa: BLE001 - reported, then the run goes on
        log_error("container-update", f"Trust notice: cannot read the pending trust "
                  f"notices: {e}", paths)
        told, lines = (), [f"trust notice: cannot tell of new publisher trusts: {e}"]
    try:
        alert = trust_alert(lines)
        delivered = send_alerts((alert,), paths) if alert is not None else 0
        if told and delivered:   # an undelivered notice is told again next run
            trust_notices.mark_sent(paths, told)
    except Exception as e:  # noqa: BLE001 - reported, then the run goes on
        text = (f"trust notices were not sent, or not marked sent ({type(e).__name__}: "
                f"{e}); they stay pending and are sent again next run")
        log_error("container-update", f"Trust notice: {text}", paths)
        print(f"ERROR: {text}", file=sys.stderr)


def _tidy(paths: BoxPaths) -> None:
    """Free disk space earlier releases left in use, container updates on or
    off. A failure is logged and printed, changes nothing about the run, and
    is tried again next night."""
    for what, step in (("old build cache", prune_old_build_cache),
                       ("unused base images", remove_unused)):
        try:
            said = step(paths)
        except Exception as e:  # noqa: BLE001 - reported, then the run goes on
            text = f"Tidying the {what} failed; it is tried again next night: {e}"
            log_error("container-update", text, paths)
            print(f"ERROR: {text}", file=sys.stderr)
        else:
            if said:
                log_operation("container-update", said, paths)
                print(said)


def _tidy_nightly(paths: BoxPaths, dry_run: bool, only: str | None) -> None:
    """The tidy, after the updates and the digest so a long first-night prune
    never eats their window; not for a dry run or a single project."""
    if not dry_run and only is None:
        _tidy(paths)


def _update_one(paths: BoxPaths, target: UpdateTarget, dry_run: bool) -> dict[str, Any]:
    try:
        if dry_run:
            return _dry_run_target(paths, target)
        return update_target_locked(paths, target)
    except Exception as e:
        # Should not happen — update_target_locked catches its own errors
        # but defense in depth: don't let one project crash the loop.
        return _failed(paths, target, e)


def _failed(paths: BoxPaths, target: UpdateTarget, error: Exception) -> dict[str, Any]:
    """The result of a project whose update raised: logged, reported in the
    run's digest, and the loop goes on with the next project."""
    log_error("container-update", f"Unhandled exception updating {target.name}: {error}",
              paths, project=target.name,
              detail={"traceback": "".join(traceback.format_exception(error))})
    # How far it got is unknown: None, not False, for what it changed.
    return {"name": target.name, "status": "failed", "reason": f"exception: {error}",
            "recreated": None, "rollback_succeeded": None}


def update_project(paths: BoxPaths, target: UpdateTarget, dry_run: bool,
                   nightly_until: datetime | None = None) -> dict[str, Any]:
    """One user project, entirely under its project lock: its lifecycle state
    is read while the lock is held, so a pause or quarantine that lands while
    the run works on other targets is honoured. The nightly autofix runs
    after the update, under the same lock, when a window end is given (its
    attempt, if any, is the result's "autofix"); before it, the rebuild of
    the installed release on any base that moved (commands/rebuild_bases)."""
    try:
        with project_lock(target.name, paths):
            if not dry_run:
                _reconcile_plugin(paths, target.name)
            result = _update_project_locked(paths, target, dry_run)
            try:
                rebuild_after_update(paths, target, result, until=nightly_until)
                if nightly_until is not None:
                    result["autofix"] = after_update(paths, target.name, result,
                                                     until=nightly_until)
            except Exception as e:   # noqa: BLE001 -- the update itself succeeded: keep its result
                result["follow_up_error"] = f"{type(e).__name__}: {e}"
                print(f"ERROR: container-update: {target.name}: updated, but the rebuild or "
                      f"autofix after it failed: {e}", file=sys.stderr)
                log_error("container-update", f"The rebuild or autofix after updating "
                          f"{target.name} failed: {e}", paths, project=target.name,
                          detail={"traceback": "".join(traceback.format_exception(e))})
            return result
    except LockError:
        return lock_skipped(paths, target)
    except Exception as e:   # noqa: BLE001 -- reported, never swallowed: the next project goes on
        return _failed(paths, target, e)


def _reconcile_plugin(paths: BoxPaths, project: str) -> None:
    """A registry plugin's ledger brought to the digest root's plugins.yml
    pins, before the gate judges it (supply_chain.plugin_release). The
    project lock is held. A failure warns; the gate then judges the
    ledger as it is."""
    try:
        release = plugin_releases(paths).get(project)
        if release is not None:
            reconcile_plugin_ledger(paths, project, PLUGIN_SERVICE, release)
    except (StateError, ValueError, OSError) as e:
        log_warning("container-update", f"Plugin {project}: its ledger could not be reconciled "
                    f"with plugins.yml: {e}", paths, project=project)


def _update_project_locked(paths: BoxPaths, target: UpdateTarget,
                        dry_run: bool) -> dict[str, Any]:
    # A CVE-quarantined project must NOT be pulled or recreated by the
    # daily container-update cron — that would silently un-quarantine on
    # the next image change. Skip entirely (no dry-run plan either;
    # the project is intentionally stopped, not paused for resume).
    #
    # Paused projects get a dry-run plan, so the operator sees pending
    # updates in the log. Nothing is pulled or recorded.
    block = is_blocked(target.name, paths)
    if block and block.reason is BlockReason.MIGRATING:
        log_operation("container-update", block.skip_message, paths, project=target.name)
        return {"name": target.name, "status": "migrating",
                "previous_digests": {}, "current_digests": {}}
    if block and block.reason is BlockReason.QUARANTINED:
        log_operation("container-update", block.skip_message, paths, project=target.name)
        return {"name": target.name, "status": "quarantined",
                "previous_digests": {}, "current_digests": {}}
    if block and block.reason is BlockReason.PAUSED:
        return _prefetch_paused(paths, target)
    if is_monitor_stopped(target.name, paths):
        # Pulling and recreating would undo the health monitor's critical
        # stop; `recover` is the way back.
        log_operation("container-update", "Skipped project stopped by the health monitor",
                      paths, project=target.name)
        return {"name": target.name, "status": SKIPPED_MONITOR_STOPPED,
                "previous_digests": {}, "current_digests": {}}
    return _update_one(paths, target, dry_run)


def _prefetch_paused(paths: BoxPaths, target: UpdateTarget) -> dict[str, Any]:
    """The plan of a paused project: nothing is pulled or recreated, and it
    reports the pending updates. A resume starts the approved digests.

    Failures are non-fatal (a registry outage, say): this is best-effort
    visibility, logged with the reason."""
    if pause_incomplete(target.name, paths):
        # Its containers may still be serving on the current images, and
        # nothing here updates them: say so rather than call it paused.
        log_warning("container-update", "Pause incomplete: the project may still be "
                    "serving on its current images, which are not updated while it "
                    f"is paused; run `pause {target.name}` again to finish, or "
                    f"`resume {target.name}`", paths, project=target.name)
    try:
        result = _dry_run_target(paths, target)
    except Exception as e:
        result = {
            "name": target.name, "status": "failed",
            "reason": f"dry_run_exception: {e}",
            "previous_digests": {}, "current_digests": {},
        }
    pending = sorted((result.get("current_digests") or {}).keys()
                     if result.get("status") == "would_change" else [])
    checked = result.get("status") != "failed"
    # Reframe status to 'paused' so the run summary doesn't count it as failed.
    result["status"] = "paused"
    result["pending_services"] = pending
    if not checked:
        log_warning(
            "container-update",
            f"Skipped paused project; could not check for pending "
            f"updates: {result.get('reason')}",
            paths, project=target.name,
        )
        return result
    msg = (f"Skipped paused project (pending updates: {', '.join(pending)})" if pending
           else "Skipped paused project (no pending updates)")
    log_operation("container-update", msg, paths, project=target.name,
                  detail={"pending_services": pending})
    return result


def _retry_locked(
    paths: BoxPaths, targets: list[UpdateTarget], results: list[dict[str, Any]],
    dry_run: bool, nightly_until: datetime | None,
) -> list[dict[str, Any]]:
    """Retry each lock-skipped project once; report any still busy."""
    by_name = {t.name: t for t in targets}
    retried: list[dict[str, Any]] = []
    for result in results:
        if result["status"] == SKIPPED_LOCKED:
            result = update_project(paths, by_name[result["name"]], dry_run, nightly_until)
            if result["status"] == SKIPPED_LOCKED:
                print(
                    f"Skipped {result['name']}: another operation holds its "
                    f"project lock. It will be updated on the next run."
                )
        retried.append(result)
    return retried


def run_container_update(
    paths: BoxPaths, *, force: bool = False, only: str | None = None,
    dry_run: bool = False,
) -> int:
    """Run the container update flow. Returns 0 on full success, 1 on any failure.

    When dry_run is True, it reports each target's plan (the gate's steps)
    and pulls, records and recreates nothing.

    A real run also runs the nightly autofix (commands.autofix_nightly) of
    every deployed project, container updates on or off, and sends its
    digest.
    """
    # Caddy too: no target may be recreated while the daemon is migrating.
    from boxmunge.lifecycle import migration_refusal
    refusal = migration_refusal("container-update", paths)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        log_warning("container-update", refusal, paths)
        return 1
    nightly_until = None if dry_run else window_end()
    # Step 0: Lock. Only root runs container-update, so its lock is root's
    # alone, in upgrade-root/: no other user can swap it under the flock.
    try:
        lock_fd = open_root_lock(paths, paths.container_update_lock)
    except OSError as e:
        print(f"ERROR: container-update cannot take its lock: {e}", file=sys.stderr)
        log_error("container-update", f"Cannot take the run lock: {e}", paths)
        return 1
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log_operation("container-update", "Skipped: another container-update is in progress", paths)
            print("Another container-update is in progress, skipping.")
            # The holder may be a dry run or a single-project run, which
            # does not autofix the fleet: this run does, project by project.
            if nightly_until is not None:
                nightly_digest(paths, [], (), only=only, until=nightly_until)
            return 0

        # Step 1: Probation gate (unless --force)
        if not force and paths.probation.exists():
            log_operation("container-update", "Skipped: platform in probation", paths)
            print("Platform is in probation, skipping container update.")
            return 0

        if not dry_run:
            _send_trust_notices(paths)
        run = _Run()
        try:
            rc = _update_all(paths, run, only=only, dry_run=dry_run,
                             nightly_until=nightly_until)
        except BaseException as e:
            # The patches already made are still reported; nothing more is
            # started. The failure stays the failure.
            if nightly_until is not None and not run.digested:
                send_digest_after_error(paths, run.results, e)
            if isinstance(e, Exception):   # an owner's abort starts no prune
                _tidy_nightly(paths, dry_run, only)
            raise
        if nightly_until is not None and not run.digested:
            nightly_digest(paths, run.results, run.done, only=only, until=nightly_until)
        _tidy_nightly(paths, dry_run, only)
        return rc

    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


@dataclass
class _Run:
    """What a run updated, for the nightly autofix that follows it however
    the run ends: the update results, the projects they cover, and whether
    the digest went out already."""
    results: list[dict[str, Any]] = field(default_factory=list)
    done: set[str] = field(default_factory=set)
    digested: bool = False


def _update_all(paths: BoxPaths, run: _Run, *, only: str | None, dry_run: bool,
                nightly_until: datetime | None) -> int:
    """Steps 2 to 6, the lock held: the exit code."""
    # Step 2: Load config
    try:
        config = load_for_job(paths, "container-update",
                              reads=("container_updates", "security"))
    except ConfigError as e:
        log_error("container-update", f"Config error: {e}", paths)
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    cu = config.get("container_updates", {})
    if not cu.get("enabled", True):
        log_operation("container-update", "Skipped: container updates disabled", paths)
        print("Container updates disabled in config, skipping.")
        return 0

    # Step 3: Build target list
    targets = build_targets(paths, config)
    if only:
        targets = [t for t in targets if t.name == only]
        if not targets:
            nightly = _only_nightly(paths, run, only, nightly_until)
            print(f"ERROR: target '{only}' not found or not enrolled{nightly}",
                  file=sys.stderr)
            return 1

    # Step 4: Update Caddy first. A Caddy recreate that failed may have left
    # the proxy down: the cascade stops. A failure that changed nothing (a
    # probe failure, digest drift) does not stop the projects' updates.
    results = run.results
    for target in targets:
        if target.is_caddy:
            result = (
                _dry_run_target(paths, target) if dry_run
                else update_target_locked(paths, target)
            )
            results.append(result)
            if result["status"] == "failed" and result.get("recreated") is not False \
                    and not dry_run:
                log_error("container-update", "Aborted: Caddy update failed", paths)
                _send_summary_alert(paths, results)
                _send_digest(paths, results)
                return 1

    # Step 5: Update user projects independently
    run.done = {t.name for t in targets if not t.is_caddy}
    for target in targets:
        if not target.is_caddy:
            results.append(update_project(paths, target, dry_run, nightly_until))

    # Step 5b: a project whose lock was held (a deploy, scan, or health
    # tick in progress) gets one more try now the others are done.
    results[:] = _retry_locked(paths, targets, results, dry_run, nightly_until)

    # Step 6: Summary
    succeeded = [r["name"] for r in results if r["status"] == "succeeded"]
    failed = [r["name"] for r in results if r["status"] == "failed"]
    no_change = [r["name"] for r in results if r["status"] == "no_change"]
    skipped = [r["name"] for r in results if r["status"] == SKIPPED_LOCKED]
    log_operation(
        "container-update", "Run complete", paths,
        detail={"succeeded": succeeded, "failed": failed,
                "no_change": no_change, "skipped_locked": skipped},
    )
    if failed:
        _send_summary_alert(paths, results)
    if not dry_run:
        _send_digest(paths, results)
    print(
        f"\nSummary: {len(succeeded)} succeeded, {len(failed)} failed, "
        f"{len(no_change)} no-change, {len(skipped)} skipped (busy)"
    )
    return 0 if not failed else 1


def _only_nightly(paths: BoxPaths, run: _Run, only: str,
                  nightly_until: datetime | None) -> str:
    """The nightly autofix of `only`, not a container-update target, and
    what came of it, for the error."""
    if nightly_until is None:
        return ""
    run.digested = True
    attempts = nightly_digest(paths, [], (), only=only, until=nightly_until)
    if not attempts:
        return "; nightly autofix: nothing patched"
    return "; nightly autofix: " + "; ".join(describe(a) for a in attempts)


def cmd_container_update(args: list[str]) -> None:
    """CLI entry point."""
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(
        "container-update", args, flags={"--force", "--dry-run"},
        max_positional=1,
    )
    only = parsed.positional[0] if parsed.positional else None
    paths = BoxPaths()
    sys.exit(run_container_update(
        paths, force=parsed.has("--force"), only=only,
        dry_run=parsed.has("--dry-run"),
    ))
