# SPDX-License-Identifier: Apache-2.0
"""Container auto-update: the nightly gate, then pull by digest, recreate,
healthcheck and rollback for image: services.

This module is invoked by `boxmunge container-update` (CLI) on a daily timer.
For each enrolled target (Caddy + opt-in user projects) the gate
(supply_chain.gate.plan_target) probes each registry service's tag, records
what it saw in the target's ledger and decides which digests apply tonight:
those that waited out the first-seen cooldown (`security.cooldown_hours`),
or any newest digest when the cooldown is off. A probe failure or digest
drift fails the target and changes nothing in it. Each applied digest is
pulled as `<repository>@<digest>`, so no tag ever moves.

Applying (apply_digests, also the decisions' path): pull, the image-user
check (user_drift), the pre-update backup, then the ledger approves the
new digests (`how=cooldown|verified|...`) and the overlay (Caddy's
compose.override.yml) is rendered from it, the containers are recreated
and must come back healthy. On failure the digest is marked `last_failed`
(never offered again); with rollback_to_previous the previous approvals
are put back, rendered and recreated, with leave_broken the target stays
on the new digest. The approval comes before the recreate so that every
start, this one included, runs what the ledger approves through the
ordinary start checks; one that does not come back healthy is undone.

A service pinned to an autofix patch (image_pins) keeps running its patch:
its upstream digest is approved, and the nightly autofix's upstream
catch-up moves it once that image is clean.

Services and containers come from the deployed inventory: the resolved
Compose model and containers found by their Compose labels.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.backup import BackupKind
from boxmunge.commands.backup_cmd import backup_locked
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import ComposeRefused, compose_up_platform
from boxmunge.container_recreate import managed, recreate_project, wait_healthy
from boxmunge.container_update_targets import UpdateTarget, persist_result
from boxmunge.deployed_inventory import (
    DeployedService, InventoryError, load_deployed_inventory, pulled_services,
)
from boxmunge.docker import DockerError
from boxmunge.docker_containers import ProjectContainer
from boxmunge.image_pins import read_pins
from boxmunge.lifecycle import is_blocked
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.manifest import load_manifest
from boxmunge.notify import notify
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.run_as import RunAsError
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest
from boxmunge.supply_chain.decisions import pinned_services
from boxmunge.supply_chain.drift import find_digest_drift
from boxmunge.supply_chain.gate import (
    PullError, Running, Step, blocking, no_publishers_trusted, plan_target, pull_by_digest,
    to_apply,
)
from boxmunge.supply_chain.ledger import How, Ledger, approve, fail, read_ledger, update_ledger
from boxmunge.supply_chain.nightly_notice import drift_message
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.user_drift import guard_pull

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

# Result status for a user project whose project lock was held.
SKIPPED_LOCKED = "skipped_locked"
# Result status for a user project the health monitor stopped.
SKIPPED_MONITOR_STOPPED = "monitor_stopped"
_OVERLAY = "compose.boxmunge.yml"
_COMPONENT = "container-update"


class UpdateError(Exception):
    """A service the update covers has no identifiable image."""


def image_services(target: UpdateTarget) -> dict[str, DeployedService]:
    """The services an update pulls and recreates: those `up` starts from a
    registry image (deployed_inventory.pulled_services).

    Raises InventoryError when the deployed model or containers cannot be read.
    """
    return pulled_services(
        load_deployed_inventory(target.project_dir, target.compose_files, target.name))


def running_images(services: dict[str, DeployedService]) -> dict[str, ProjectContainer]:
    """For each service, a container standing for the image all its replicas run.

    Raises UpdateError when a service has no container, or its replicas run
    different images: then there is nothing reliable to compare against or
    to roll back to, and treating it as "no change" would hide it.
    """
    running: dict[str, ProjectContainer] = {}
    for name, svc in services.items():
        kept = managed(svc.containers)
        if not kept:
            raise UpdateError(
                f"service {name!r} has no container, so the image it runs is "
                f"unknown. Deploy or resume the project, then update again."
            )
        ids = sorted({c.image_id for c in kept})
        if len(ids) > 1:
            raise UpdateError(
                f"the containers of service {name!r} run different images "
                f"({', '.join(ids)}). Redeploy the project so they agree."
            )
        running[name] = kept[0]
    return running


def one_shot_services(services: dict[str, DeployedService]) -> frozenset[str]:
    """Services whose containers had all run to completion before the update
    (exited 0, not restarted by their policy): a migration, say.

    Judged on the pre-update snapshot, because Compose's default restart
    policy is "no": a long-running service that an update makes exit 0 (a
    wrong CMD, a help text) looks the same afterwards, and must fail.
    """
    return frozenset(
        name for name, svc in services.items()
        if (kept := managed(svc.containers))
        and all(c.finished_cleanly for c in kept)
    )


@dataclass(frozen=True)
class _Target:
    """What a target runs: its registry services, a container per service,
    and its ledger as read before the run."""

    services: dict[str, DeployedService]
    running: dict[str, ProjectContainer]
    ledger: Ledger


def _now() -> datetime:
    return datetime.now(timezone.utc)


def target_context(paths: BoxPaths, target: UpdateTarget) -> _Target:
    """Raises InventoryError, UpdateError or StateError."""
    services = image_services(target)
    return _Target(services, running_images(services), read_ledger(paths, target.name))


def approved_digests(ledger: Ledger, services: Mapping[str, Any]) -> dict[str, str]:
    """{service: approved digest} of `services` (those approved)."""
    return {svc: e.approved.digest for svc, e in sorted(ledger.services.items())
            if svc in services and e.approved is not None}


def plan(paths: BoxPaths, target: UpdateTarget, ctx: _Target, *, dry_run: bool,
         ) -> tuple[Ledger, tuple[Step, ...]]:
    """The gate's plan for the target (supply_chain.gate.plan_target). A
    dry run pulls nothing. Raises DockerError, StateError or PullError."""
    pins = () if target.is_caddy else read_pins(paths, target.name)
    drift = find_digest_drift(ctx.ledger, docker_containers.project_containers(target.name),
                              pins=pins)
    held = frozenset() if target.is_caddy else pinned_services(paths, target.name)
    running = {svc: Running(str(ctx.services[svc].image), c.image_id)
               for svc, c in ctx.running.items()}
    return plan_target(ctx.ledger, running, now=_now(),
                       hours=target.cooldown_hours, held=lambda s: s in held,
                       verified=no_publishers_trusted,
                       pull=None if dry_run else pull_by_digest, drift=drift)


def _new_result(target: UpdateTarget) -> dict[str, Any]:
    return {
        "name": target.name,
        "ts": _now().isoformat(),
        "status": "succeeded",
        "rollback_attempted": False,
        "rollback_succeeded": None,
        # Approved digests, {service: sha256:...}, before and after the run.
        "previous_digests": {},
        "current_digests": {},
        "reason": None,
        # Whether the update recreated containers (a rollback's recreate
        # included): False means the project still runs what it ran before.
        "recreated": False,
        # The gate's steps, the services applied healthy, and notes on them.
        "plan": (),
        "applied": [],
        "notes": [],
    }


def lock_skipped(paths: BoxPaths, target: UpdateTarget) -> dict[str, Any]:
    """The result for a user project whose project lock is held.

    Contention with a deploy, scan, or health tick is routine on a busy
    box, not a failure: skip (the caller retries once) and record nothing,
    so a project skipped day after day goes stale in the container-updates
    health check.
    """
    result = _new_result(target)
    result["status"] = SKIPPED_LOCKED
    result["reason"] = "project lock held by another operation"
    log_warning(_COMPONENT, f"Skipped {target.name}: project lock held by another operation",
                paths, project=target.name)
    return result


def update_target_locked(paths: BoxPaths, target: UpdateTarget) -> dict[str, Any]:
    """Update a single target. Returns a result dict suitable for logging.

    For a user project the caller holds its project lock for the whole
    update, so it cannot interleave with a deploy, stage, restore, CVE
    quarantine, decision or health tick (container_update_cmd.update_project).
    Caddy is not a project and has no project lock.
    """
    result = _new_result(target)
    if not target.is_caddy:
        refused = _refused_status(paths, target)
        if refused is not None:
            result["status"] = refused
            return result
    try:
        ctx = target_context(paths, target)
    except (InventoryError, UpdateError, StateError) as e:
        return _fail(paths, target, result, f"inventory_failed: {e}")
    if not ctx.services:
        # Build-only: nothing to probe or pull. no_change, with a fresh
        # timestamp, neither failed nor stale.
        log_operation(_COMPONENT, f"No image: services in {target.name} (build-only) — "
                      f"nothing to pull", paths, project=target.name)
        return _no_change(paths, target, result, {})
    result["previous_digests"] = approved_digests(ctx.ledger, ctx.services)
    try:
        planned, steps = plan(paths, target, ctx, dry_run=False)
    except PullError as e:
        return _fail(paths, target, result, f"pull_failed: {e}")
    except (DockerError, StateError) as e:
        return _fail(paths, target, result, f"inventory_failed: {e}")
    result["plan"] = steps
    log_operation(_COMPONENT, f"Plan for {target.name}: " + "; ".join(
        f"{s.service} {s.kind.value}" for s in steps), paths, project=target.name,
        detail={"plan": [{"service": s.service, "kind": s.kind.value, "digest": s.digest,
                          "detail": s.detail} for s in steps]})
    blocked = blocking(steps)
    if blocked is not None and blocked.startswith("probe_failed"):
        return _fail(paths, target, result, blocked)
    try:
        _record(paths, target, ctx.ledger, planned)
    except Exception as e:  # noqa: BLE001 — the ledger or render failed; nothing recreated
        return _fail(paths, target, result, f"ledger_failed: {type(e).__name__}: {e}")
    if blocked is not None:
        title, body = drift_message(target.name, steps, _restore_command(paths, target))
        notify(paths, title, body, component=_COMPONENT,
               project=None if target.is_caddy else target.name, priority=0)
        return _fail(paths, target, result, blocked)
    changes = to_apply(steps)
    if not changes:
        log_operation(_COMPONENT, f"No digest to apply for {target.name}", paths,
                      project=target.name)
        return _no_change(paths, target, result, approved_digests(planned, ctx.services))
    return _apply(paths, target, result, replace(ctx, ledger=planned), changes)


def apply_digests(paths: BoxPaths, target: UpdateTarget, digests: Mapping[str, str],
                  how: How) -> dict[str, Any]:
    """Apply `digests` ({service: digest}) to the target now, approved by
    `how`, through the same pull, backup, recreate, health and rollback
    path as the nightly gate. The caller holds the project lock (a user
    project). Returns the result, persisted like a container-update run."""
    result = _new_result(target)
    try:
        ctx = target_context(paths, target)
    except (InventoryError, UpdateError, StateError) as e:
        return _fail(paths, target, result, f"inventory_failed: {e}")
    result["previous_digests"] = approved_digests(ctx.ledger, ctx.services)
    return _apply(paths, target, result, ctx, {s: (d, how) for s, d in digests.items()})


def _refused_status(paths: BoxPaths, target: UpdateTarget) -> str | None:
    """Checked under the lock: a CVE scan may have quarantined the project,
    or the operator paused it, while this run worked on earlier targets."""
    block = is_blocked(target.name, paths)
    if block:
        log_operation(_COMPONENT, f"Refused to update {block.reason.value} project "
                      f"'{target.name}'", paths, project=target.name)
        return block.reason.value
    if is_monitor_stopped(target.name, paths):
        # A recreate would undo the health monitor's critical stop.
        log_operation(_COMPONENT, f"Refused to update '{target.name}': stopped by the "
                      f"health monitor", paths, project=target.name)
        return SKIPPED_MONITOR_STOPPED
    return None


def _record(paths: BoxPaths, target: UpdateTarget, before: Ledger, planned: Ledger) -> None:
    """Write tonight's observations; render again when an identification
    approved a digest, so the next start runs it. The project lock (Caddy:
    container-update's own lock) keeps the ledger as it was read."""
    if planned == before:
        return

    def change(ledger: Ledger) -> Ledger:
        if ledger != before:
            raise StateError(f"{paths.supply_chain_ledger(target.name)} changed while "
                             f"container-update planned {target.name}; run it again")
        return planned
    update_ledger(paths, target.name, change)
    if approved_digests(planned, planned.services) != approved_digests(before, before.services):
        _render(paths, target)


def _apply(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], ctx: _Target,
           changes: Mapping[str, tuple[str, How]]) -> dict[str, Any]:
    ledger = ctx.ledger
    unknown = sorted(set(changes) - set(ctx.services) | set(changes) - set(ledger.services))
    if unknown:
        return _fail(paths, target, result, f"unknown_service: {', '.join(unknown)} is not a "
                     f"registry service of {target.name} in its ledger")
    if not target.is_caddy and _OVERLAY not in target.compose_files:
        return _fail(paths, target, result, f"overlay_missing: {target.name} has no "
                     f"{_OVERLAY}, which runs the approved digests. Run "
                     f"`{_restore_command(paths, target)}`")
    refs = {svc: parse_image_ref(ledger.services[svc].repository).by_digest(digest)
            for svc, (digest, _) in sorted(changes.items())}
    try:
        ids = {svc: pull_by_digest(ref) for svc, ref in refs.items()}
    except (PullError, ValueError) as e:
        return _fail(paths, target, result, f"pull_failed: {e}")
    # A service that runs as its image's own user would change who writes
    # its data with the new image; only a deploy decides that (user_drift).
    if not target.is_caddy:
        try:
            moved = guard_pull(paths, target.name, refs,
                               {svc: ctx.running[svc].image_id for svc in refs},
                               component=_COMPONENT)
        except (DockerError, RunAsError) as e:
            return _fail(paths, target, result, f"inventory_failed: {e}")
        if moved:
            return _fail(paths, target, result, "user_changed: " + "; ".join(
                f"{svc}: {why}" for svc, why in moved.items()))
    # The pre-update backup, only now that a recreate will happen: the
    # running containers are untouched, so it captures the current data.
    if target.has_backup and backup_locked(target.name, paths, kind=BackupKind.PREUPDATE) != 0:
        return _fail(paths, target, result, "backup_failed",
                     message=f"Backup failed for {target.name}, aborting update")
    try:
        if not _switch(paths, target, result, ctx, changes, ids):
            return result  # failed before the recreate; recorded
    except BaseException as e:
        # Unexpected: put the approvals back, so what the box approves is
        # what passed its checks; the failure stays the failure.
        for problem in _undo(paths, target, ledger, changes, failed=False):
            e.add_note(problem)
        raise
    result["current_digests"] = approved_digests(read_ledger(paths, target.name), ctx.services)
    persist_result(paths, target, result)
    return result


def _switch(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], ctx: _Target,
            changes: Mapping[str, tuple[str, How]], ids: Mapping[str, str]) -> bool:
    """Approve, render, recreate, health-check; roll back as the strategy
    says. False when it stopped before the recreate (the failure recorded)."""
    now = _now()

    def approve_all(ledger: Ledger) -> Ledger:
        services = dict(ledger.services)
        for svc, (digest, how) in changes.items():
            services[svc] = approve(services[svc], digest, how, now, ids[svc])
        return replace(ledger, services=services)
    try:
        update_ledger(paths, target.name, approve_all)
        _render(paths, target)
    except Exception as e:  # noqa: BLE001 — nothing recreated yet
        problems = _undo(paths, target, ctx.ledger, changes, failed=False)
        _fail(paths, target, result, "; ".join([f"render_failed: {e}", *problems]))
        return False
    result["recreated"] = True
    services = ctx.services
    try:
        _recreate(paths, target)
        healthy, unhealthy = wait_healthy(target.name, list(services),
                                          one_shot_services(services))
    except ComposeRefused as e:
        result["recreated"] = False
        problems = _undo(paths, target, ctx.ledger, changes, failed=False)
        _fail(paths, target, result, "; ".join([f"refused: {e}", *problems]))
        return False
    except DockerError as e:
        healthy, unhealthy = False, [f"(docker: {e})"]
    if not healthy:
        result["status"], result["reason"] = "failed", f"unhealthy: {','.join(unhealthy)}"
        _after_failure(paths, target, result, ctx, changes)
        log_error(_COMPONENT, f"Update of {target.name} failed: {result['reason']}", paths,
                  project=target.name, detail={
                      "strategy": target.strategy, "applied": dict(changes),
                      "rollback_attempted": result["rollback_attempted"],
                      "rollback_succeeded": result["rollback_succeeded"]})
    else:
        result["applied"] = sorted(changes)
        result["notes"] = _pin_notes(paths, target, ctx.ledger, changes)
        log_operation(_COMPONENT, f"Updated {target.name}", paths, project=target.name,
                      detail={"previous": result["previous_digests"],
                              "applied": {s: d for s, (d, _) in changes.items()}})
    return True


def _after_failure(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
                   ctx: _Target, changes: Mapping[str, tuple[str, How]]) -> None:
    """The applied digests failed: never offer them again. rollback_to_previous
    puts the previous approvals back and recreates on them; leave_broken
    keeps the target on the new digests."""
    if target.strategy != "rollback_to_previous":
        def mark(ledger: Ledger) -> Ledger:
            return replace(ledger, services={**ledger.services, **{
                svc: fail(ledger.services[svc], digest) for svc, (digest, _) in changes.items()}})
        update_ledger(paths, target.name, mark)
        return
    result["rollback_attempted"] = True
    log_warning(_COMPONENT, f"Rolling back {target.name} to its previous digests", paths,
                project=target.name)
    problems = _undo(paths, target, ctx.ledger, changes, failed=True)
    if problems:
        result["rollback_succeeded"] = False
        result["reason"] += "; " + "; ".join(problems)
        return
    try:
        _recreate(paths, target)
        healthy, _ = wait_healthy(target.name, list(ctx.services),
                                  one_shot_services(ctx.services))
    except (ComposeRefused, DockerError) as e:
        log_error(_COMPONENT, f"Rollback recreate failed: {e}", paths, project=target.name)
        healthy = False
    result["rollback_succeeded"] = healthy
    (log_operation if healthy else log_error)(
        _COMPONENT, f"Rollback {'succeeded' if healthy else 'unhealthy'} for {target.name}",
        paths, project=target.name)


def _undo(paths: BoxPaths, target: UpdateTarget, before: Ledger,
          changes: Mapping[str, Any], *, failed: bool) -> list[str]:
    """Put back the approvals `before` had for the changed services (marking
    the new digests failed when `failed`) and render them. Returns the
    problems, each naming what is left and the fix; [] when done."""
    def restore(ledger: Ledger) -> Ledger:
        services = dict(ledger.services)
        for svc, (digest, _) in changes.items():
            prev = before.services[svc]
            entry = replace(services[svc], approved=prev.approved, image_id=prev.image_id,
                            last_failed=prev.last_failed)
            services[svc] = fail(entry, digest) if failed else entry
        return replace(ledger, services=services)
    try:
        update_ledger(paths, target.name, restore)
        _render(paths, target)
    except Exception as e:  # noqa: BLE001 — reported, with the fix
        text = (f"rollback_failed: the previous approvals of {target.name} could not be "
                f"put back ({type(e).__name__}: {e}); run `{_restore_command(paths, target)}`")
        log_error(_COMPONENT, text, paths, project=target.name)
        return [text]
    return []


def _pin_notes(paths: BoxPaths, target: UpdateTarget, before: Ledger,
               changes: Mapping[str, tuple[str, How]]) -> list[str]:
    """A service pinned to an autofix patch stays on it, visibly."""
    if target.is_caddy:
        return []
    notes = []
    for pin in read_pins(paths, target.name):
        if pin.service in changes:
            prev = before.services[pin.service].approved
            notes.append(f"{pin.service} runs its autofix patch (built on "
                         f"{prev.digest if prev else 'its earlier image'}); upstream "
                         f"{changes[pin.service][0]} is approved, and the nightly autofix's "
                         f"upstream catch-up moves it once that image is clean")
    return notes


def _render(paths: BoxPaths, target: UpdateTarget) -> None:
    """Render what the ledger approves into the file the target's start
    runs. Raises StateError, ManifestError or ComposeError."""
    if target.is_caddy:
        caddy_digest.render(paths)
    else:
        prepare_compose_override(paths, load_manifest(target.project_dir / "manifest.yml"),
                                 component=_COMPONENT)


def _recreate(paths: BoxPaths, target: UpdateTarget) -> None:
    """Recreate the target's containers from its local images. A user
    project goes through the start checks. Raises ComposeRefused or DockerError."""
    if target.is_caddy:
        compose_up_platform(target.project_dir, target.compose_files, target.name, build=False)
    else:
        recreate_project(paths, target.name, target.compose_files, component=_COMPONENT)


def _restore_command(paths: BoxPaths, target: UpdateTarget) -> str:
    """The command that runs the target's approved digests again."""
    if target.is_caddy:
        files = " ".join(f"-f {f}" for f in target.compose_files)
        return f"cd {target.project_dir} && docker compose {files} up -d"
    return redeploy_or_bare(paths, target.name)


def _no_change(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
               approved: dict[str, str]) -> dict[str, Any]:
    result["status"] = "no_change"
    result["current_digests"] = approved
    persist_result(paths, target, result)
    return result


def _fail(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any], reason: str,
          *, message: str | None = None) -> dict[str, Any]:
    """Record a failed run that changed nothing, and return its result."""
    result["status"] = "failed"
    result["reason"] = reason
    result["current_digests"] = result["previous_digests"]
    log_error(_COMPONENT, message or f"Update failed for {target.name}: {reason}",
              paths, project=target.name,
              detail={"strategy": target.strategy, "reason": reason,
                      "previous_digests": result["previous_digests"]})
    persist_result(paths, target, result)
    return result
