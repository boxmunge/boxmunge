# SPDX-License-Identifier: Apache-2.0
"""Applying digests to a container-update target, and undoing an interrupted apply.

apply_changes pulls each `<repository>@<digest>`, runs the image-user
check (user_drift) and the pre-update backup, then, under the target's
ledger lock, writes the in-flight record (supply_chain.inflight) and
approves the new digests. It renders the overlay (Caddy's
compose.override.yml) from the ledger, recreates through the ordinary
start checks and waits for the services to be healthy. Approving first is
what lets every start, this one included, run what the ledger approves.

A digest that does not come back healthy is marked failed (in the record
first, then in the ledger), so it is never offered again. With
rollback_to_previous the previous approvals go back, are rendered and
recreated on; with leave_broken the target stays on the new digests. A
healthy run, a finished rollback, or a failure that recreated nothing
removes the record. Anything that stops the run between the approval and
its end (SIGTERM, an exception) leaves it, and the next container-update of
the target restores from it (undo_interrupted), except what a newer
approval has superseded. A kill while leave_broken records its failure
leaves the record too, so the next run rolls back to the previous
approval: the safe side, not leave_broken's.

When every changed service runs an autofix patch (image_pins), nothing is
recreated: the approval is recorded, and the nightly autofix's upstream
catch-up moves the service once the image is clean.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any

from boxmunge.backup import BackupKind
from boxmunge.commands.backup_cmd import backup_locked
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import ComposeRefused, compose_up_platform
from boxmunge.container_recreate import recreate_project, wait_healthy
from boxmunge.container_update_targets import UpdateTarget, persist_result
from boxmunge.deployed_inventory import DeployedService
from boxmunge.docker import DockerError
from boxmunge.docker_containers import ProjectContainer
from boxmunge.image_pins import read_pins
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.manifest import load_manifest
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.run_as import RunAsError
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest
from boxmunge.supply_chain.gate import PullError, pull_by_digest
from boxmunge.supply_chain.inflight import (
    InFlight, Pending, clear_inflight, write_inflight,
)
from boxmunge.supply_chain.ledger import (
    Approval, How, Ledger, approve, fail, read_ledger, update_ledger,
)
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.timestamps import to_z
from boxmunge.user_drift import guard_pull

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "container-update"
_OVERLAY = "compose.boxmunge.yml"


@dataclass(frozen=True)
class UpdateContext:
    """What a target runs: its registry services, a container per service,
    the one-shot services among them, and its ledger as the run read it."""

    services: dict[str, DeployedService]
    running: dict[str, ProjectContainer]
    one_shots: frozenset[str]
    ledger: Ledger


def approved_digests(ledger: Ledger, services: Mapping[str, Any]) -> dict[str, str]:
    """{service: approved digest} of `services` (those approved)."""
    return {svc: e.approved.digest for svc, e in sorted(ledger.services.items())
            if svc in services and e.approved is not None}


def apply_changes(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
                  ctx: UpdateContext, changes: Mapping[str, tuple[str, How]],
                  now: datetime) -> dict[str, Any]:
    """Apply `changes` ({service: (digest, how)}); the persisted result."""
    ledger = ctx.ledger
    unknown = sorted(set(changes) - set(ctx.services) | set(changes) - set(ledger.services))
    if unknown:
        return fail_result(paths, target, result, f"unknown_service: {', '.join(unknown)} is "
                           f"not a registry service of {target.name} in its ledger")
    if not target.is_caddy and _OVERLAY not in target.compose_files:
        return fail_result(paths, target, result, f"overlay_missing: {target.name} has no "
                           f"{_OVERLAY}, which runs the approved digests. Run "
                           f"`{restore_command(paths, target)}`")
    try:
        patched = set() if target.is_caddy else {p.service for p in read_pins(paths, target.name)}
    except StateError as e:
        return fail_result(paths, target, result, f"inventory_failed: {e}")
    refs = {svc: parse_image_ref(ledger.services[svc].repository).by_digest(digest)
            for svc, (digest, _) in sorted(changes.items())}
    try:
        ids = {svc: pull_by_digest(ref) for svc, ref in refs.items()}
    except (PullError, ValueError) as e:
        return fail_result(paths, target, result, f"pull_failed: {e}")
    if not target.is_caddy:
        try:
            moved = guard_pull(paths, target.name, refs,
                               {svc: ctx.running[svc].image_id for svc in refs},
                               component=COMPONENT)
        except (DockerError, RunAsError) as e:
            return fail_result(paths, target, result, f"inventory_failed: {e}")
        if moved:
            return fail_result(paths, target, result, "user_changed: " + "; ".join(
                f"{svc}: {why}" for svc, why in moved.items()))
    recreating = bool(set(changes) - patched)
    # The pre-update backup, only when a recreate will happen: the running
    # containers are untouched, so it captures the current data.
    if recreating and target.has_backup and \
            backup_locked(target.name, paths, kind=BackupKind.PREUPDATE) != 0:
        return fail_result(paths, target, result, "backup_failed",
                           message=f"Backup failed for {target.name}, aborting update")
    try:
        if not _switch(paths, target, result, ctx, changes, ids, now,
                       recreating=recreating, patched=patched):
            return result  # failed before the recreate; recorded
    except BaseException as e:
        e.add_note(f"{paths.supply_chain_inflight(target.name)} is left: the next "
                   f"container-update of {target.name} puts the previous approvals back")
        raise
    result["current_digests"] = approved_digests(read_ledger(paths, target.name), ctx.services)
    persist_result(paths, target, result)
    return result


def _switch(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], ctx: UpdateContext,
            changes: Mapping[str, tuple[str, How]], ids: Mapping[str, str], now: datetime,
            *, recreating: bool, patched: set[str]) -> bool:
    """Approve, render, recreate, health-check; roll back as the strategy
    says. False when it stopped before the recreate (the failure recorded)."""
    records: list[InFlight] = []

    def approve_all(ledger: Ledger) -> Ledger:
        record = InFlight(target.name, now, {
            svc: Pending(digest, how, ledger.services[svc].approved,
                         ledger.services[svc].image_id, ledger.services[svc].last_failed, False)
            for svc, (digest, how) in changes.items()})
        write_inflight(paths, record)   # under the ledger lock, before the approval
        records.append(record)
        services = dict(ledger.services)
        for svc, (digest, how) in changes.items():
            services[svc] = approve(services[svc], digest, how, now, ids[svc])
        return replace(ledger, services=services)
    try:
        update_ledger(paths, target.name, approve_all)
        render(paths, target)
    except Exception as e:  # noqa: BLE001 — nothing recreated yet
        problems = _undo(paths, target, records[0], failed=False) if records else []
        fail_result(paths, target, result, "; ".join([f"render_failed: {e}", *problems]))
        return False
    record = records[0]
    if not recreating:
        clear_inflight(paths, target.name)
        _healthy(paths, target, result, ctx, changes, patched)
        return True
    result["recreated"] = True
    try:
        recreate(paths, target)
        healthy, unhealthy = wait_healthy(target.name, list(ctx.services), ctx.one_shots)
    except ComposeRefused as e:
        result["recreated"] = False
        problems = _undo(paths, target, record, failed=False)
        fail_result(paths, target, result, "; ".join([f"refused: {e}", *problems]))
        return False
    except DockerError as e:
        healthy, unhealthy = False, [f"(docker: {e})"]
    if healthy:
        clear_inflight(paths, target.name)
        _healthy(paths, target, result, ctx, changes, patched)
        return True
    result["status"], result["reason"] = "failed", f"unhealthy: {','.join(unhealthy)}"
    _after_failure(paths, target, result, ctx, record)
    log_error(COMPONENT, f"Update of {target.name} failed: {result['reason']}", paths,
              project=target.name, detail={
                  "strategy": target.strategy, "applied": dict(changes),
                  "rollback_attempted": result["rollback_attempted"],
                  "rollback_succeeded": result["rollback_succeeded"]})
    return True


def _healthy(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], ctx: UpdateContext,
             changes: Mapping[str, tuple[str, How]], patched: set[str]) -> None:
    result["applied"] = sorted(changes)
    result["notes"] = [
        f"{svc} runs its autofix patch (built on "
        f"{prev.digest if (prev := ctx.ledger.services[svc].approved) else 'its earlier image'}"
        f"); upstream {changes[svc][0]} is approved, and the nightly autofix's upstream "
        f"catch-up moves it once that image is clean"
        for svc in sorted(set(changes) & patched)]
    log_operation(COMPONENT, f"Updated {target.name}", paths, project=target.name,
                  detail={"previous": result["previous_digests"],
                          "applied": {s: d for s, (d, _) in changes.items()}})


def _after_failure(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
                   ctx: UpdateContext, record: InFlight) -> None:
    """The applied digests failed: the record says so first, so no
    interruption from here on loses the failure. rollback_to_previous puts
    the previous approvals back and recreates on them; leave_broken keeps
    the target on the new digests."""
    failed = replace(record, services={svc: replace(p, failed=True)
                                       for svc, p in record.services.items()})

    def mark(ledger: Ledger) -> Ledger:
        write_inflight(paths, failed)
        if target.strategy == "rollback_to_previous":
            return ledger
        return replace(ledger, services={**ledger.services, **{
            svc: fail(ledger.services[svc], p.digest) for svc, p in failed.services.items()}})
    update_ledger(paths, target.name, mark)
    if target.strategy != "rollback_to_previous":
        clear_inflight(paths, target.name)
        return
    result["rollback_attempted"] = True
    log_warning(COMPONENT, f"Rolling back {target.name} to its previous digests", paths,
                project=target.name)
    problems = _undo(paths, target, failed, failed=True)
    if problems:
        result["rollback_succeeded"] = False
        result["reason"] += "; " + "; ".join(problems)
        return
    try:
        recreate(paths, target)
        healthy, _ = wait_healthy(target.name, list(ctx.services), ctx.one_shots)
    except (ComposeRefused, DockerError) as e:
        log_error(COMPONENT, f"Rollback recreate failed: {e}", paths, project=target.name)
        healthy = False
    clear_inflight(paths, target.name)
    result["rollback_succeeded"] = healthy
    (log_operation if healthy else log_error)(
        COMPONENT, f"Rollback {'succeeded' if healthy else 'unhealthy'} for {target.name}",
        paths, project=target.name)


def _restore_ledger(paths: BoxPaths, record: InFlight, *, failed: bool) -> None:
    """Put back the approvals the record holds (marking a failed digest)."""
    def restore(ledger: Ledger) -> Ledger:
        services = dict(ledger.services)
        for svc, p in record.services.items():
            entry = replace(services[svc], approved=p.approved, image_id=p.image_id,
                            last_failed=p.last_failed)
            services[svc] = fail(entry, p.digest) if failed or p.failed else entry
        return replace(ledger, services=services)
    update_ledger(paths, record.target, restore)


def _undo(paths: BoxPaths, target: UpdateTarget, record: InFlight, *,
          failed: bool) -> list[str]:
    """Put back the previous approvals and render them. When nothing is to
    be recreated after (`failed` False: the run stopped before its recreate)
    the record goes. Returns the problems, each naming the fix; [] when done."""
    try:
        _restore_ledger(paths, record, failed=failed)
        render(paths, target)
    except Exception as e:  # noqa: BLE001 — reported, with the fix; the record stays
        text = (f"rollback_failed: the previous approvals of {target.name} could not be "
                f"put back ({type(e).__name__}: {e}); the next container-update tries "
                f"again from {paths.supply_chain_inflight(target.name)}, or run "
                f"`{restore_command(paths, target)}`")
        log_error(COMPONENT, text, paths, project=target.name)
        return [text]
    if not failed:
        clear_inflight(paths, target.name)
    return []


@dataclass(frozen=True)
class Undo:
    """What undo_interrupted put back (`restored`, one text per service),
    what it left because a newer approval superseded it (`superseded`),
    and, for each service restored to not yet identified, the tag and the
    image ID it must still name (`tags`)."""

    restored: tuple[str, ...]
    superseded: tuple[str, ...]
    tags: tuple[tuple[str, str, str | None], ...]


def undo_interrupted(paths: BoxPaths, record: InFlight) -> Undo:
    """Put back, under the ledger lock, the previous approval of each
    service the interrupted update left as it left it: still approved at
    the digest it applied, at the time it started (or already restored by
    its rollback). A service gone from the ledger, or approved since (a
    deploy, a decision), is superseded and left alone: a stale record never
    overwrites a newer approval. With nothing restored the record goes."""
    restored: list[str] = []
    superseded: list[str] = []
    tags: list[tuple[str, str, str | None]] = []

    def restore(ledger: Ledger) -> Ledger:
        restored.clear(), superseded.clear(), tags.clear()
        services = dict(ledger.services)
        for svc, p in sorted(record.services.items()):
            cur = services.get(svc)
            # The approval the interrupted run wrote, exactly: a deploy of the
            # same digest keeps its time (release_digests) but not its how.
            ours = cur is not None and cur.approved == Approval(p.digest, p.how,
                                                                record.started_at)
            rolled_back = cur is not None and cur.approved == p.approved
            if not (ours or rolled_back):
                why = ("it is gone from the ledger" if cur is None
                       else "it is not yet identified now" if cur.approved is None
                       else f"superseded by {cur.approved.how} at {to_z(cur.approved.at)}")
                superseded.append(f"{svc}: {why}; nothing restored")
                continue
            assert cur is not None
            entry = replace(cur, approved=p.approved, image_id=p.image_id,
                            last_failed=p.last_failed)
            services[svc] = fail(entry, p.digest) if p.failed else entry
            if p.approved is None:
                tags.append((svc, cur.ref, p.image_id))
            restored.append(f"{svc} "
                            f"{p.approved.digest if p.approved else 'its tag (not yet identified)'}")
        return replace(ledger, services=services)
    update_ledger(paths, record.target, restore)
    if not restored:
        clear_inflight(paths, record.target)
    return Undo(tuple(restored), tuple(superseded), tuple(tags))


def render(paths: BoxPaths, target: UpdateTarget) -> None:
    """Render what the ledger approves into the file the target's start
    runs. Raises StateError, ManifestError or ComposeError."""
    if target.is_caddy:
        caddy_digest.render(paths)
    else:
        prepare_compose_override(paths, load_manifest(target.project_dir / "manifest.yml"),
                                 component=COMPONENT)


def recreate(paths: BoxPaths, target: UpdateTarget) -> None:
    """Recreate the target's containers from its local images. A user
    project goes through the start checks, Caddy through the site files' check
    (caddy_site_guard.before_start). Raises ComposeRefused or DockerError."""
    if target.is_caddy:
        # A recreate loads every site file, outside caddy_reload_locked's check.
        from boxmunge.caddy_site_guard import Unchecked, before_start
        try:
            before_start(paths, "Caddy was not updated; the old container keeps running")
        except Unchecked as e:  # refused: the update is undone, nothing recreated
            raise ComposeRefused(str(e)) from e
        compose_up_platform(target.project_dir, target.compose_files, target.name, build=False)
    else:
        recreate_project(paths, target.name, target.compose_files, component=COMPONENT)


def restore_command(paths: BoxPaths, target: UpdateTarget) -> str:
    """The command that runs the target's approved digests again."""
    if target.is_caddy:
        files = " ".join(f"-f {f}" for f in target.compose_files)
        return f"cd {target.project_dir} && docker compose {files} up -d"
    return redeploy_or_bare(paths, target.name)


def no_change(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
              approved: dict[str, str]) -> dict[str, Any]:
    result["status"] = "no_change"
    result["current_digests"] = approved
    persist_result(paths, target, result)
    return result


def fail_result(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], reason: str,
                *, message: str | None = None) -> dict[str, Any]:
    """Record a failed run that changed nothing, and return its result."""
    result["status"] = "failed"
    result["reason"] = reason
    result["current_digests"] = result["previous_digests"]
    log_error(COMPONENT, message or f"Update failed for {target.name}: {reason}",
              paths, project=target.name,
              detail={"strategy": target.strategy, "reason": reason,
                      "previous_digests": result["previous_digests"]})
    persist_result(paths, target, result)
    return result
