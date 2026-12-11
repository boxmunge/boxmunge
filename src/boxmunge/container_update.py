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

Applying (apply_digests, also the decisions' path) is container_update_apply:
pull by digest, the image-user check, the pre-update backup, the in-flight
record and the approval, render, recreate, health wait, and on failure the
digest marked failed and, with rollback_to_previous, the previous approval
put back. An update that was interrupted is undone by the next run of its
target before anything else.

Digest drift is pushed once per episode (target state `drift`).

Services and containers come from the deployed inventory: the resolved
Compose model and containers found by their Compose labels.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.container_recreate import managed, wait_healthy
from boxmunge.container_update_apply import (
    COMPONENT, Undo, UpdateContext, apply_changes, approved_digests, fail_result, no_change,
    recreate, render, restore_command, undo_interrupted,
)
from boxmunge.container_update_targets import TargetStateError, UpdateTarget, read_target_state
from boxmunge.deployed_inventory import (
    DeployedService, InventoryError, load_deployed_inventory, pulled_services,
)
from boxmunge.docker import DockerError
from boxmunge.docker_containers import ProjectContainer
from boxmunge.image_pins import read_pins
from boxmunge.lifecycle import is_blocked
from boxmunge.log import log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.state import StateError
from boxmunge.supply_chain.drift import find_digest_drift
from boxmunge.supply_chain.gate import (
    PullError, Running, Step, StepKind, blocking, plan_target,
    pull_by_digest, to_apply,
)
from boxmunge.supply_chain.inflight import clear_inflight, read_inflight
from boxmunge.supply_chain.ledger import How, Ledger, read_ledger, update_ledger
from boxmunge.supply_chain.nightly_notice import drift_message
from boxmunge.supply_chain.signatures import signature_check
from boxmunge.supply_chain.stance import NOT_HELD, held
from boxmunge.supply_chain.timestamps import to_z

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

# Result status for a user project whose project lock was held.
SKIPPED_LOCKED = "skipped_locked"
# Result status for a user project the health monitor stopped.
SKIPPED_MONITOR_STOPPED = "monitor_stopped"
_COMPONENT = COMPONENT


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


def _now() -> datetime:
    return datetime.now(timezone.utc)


def target_context(paths: BoxPaths, target: UpdateTarget) -> UpdateContext:
    """Raises InventoryError, UpdateError or StateError."""
    services = image_services(target)
    return UpdateContext(services, running_images(services), one_shot_services(services),
                         read_ledger(paths, target.name))


def plan(paths: BoxPaths, target: UpdateTarget, ctx: UpdateContext, *, dry_run: bool,
         ) -> tuple[Ledger, tuple[Step, ...]]:
    """The gate's plan for the target (supply_chain.gate.plan_target). A
    dry run pulls nothing. Raises DockerError, StateError or PullError."""
    pins = () if target.is_caddy else read_pins(paths, target.name)
    drift = find_digest_drift(ctx.ledger, docker_containers.project_containers(target.name),
                              pins=pins)
    holds = NOT_HELD if target.is_caddy else held(paths, target.name, target.update_stance)
    running = {svc: Running(str(ctx.services[svc].image), c.image_id)
               for svc, c in ctx.running.items()}
    now = _now()
    return plan_target(ctx.ledger, running, now=now,
                       hours=target.cooldown_hours, held=holds.why,
                       verified=signature_check(paths, target.name, now),
                       pull=None if dry_run else pull_by_digest, drift=drift,
                       paths=None if dry_run else paths)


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
        # The digest drift the run found (None: it did not look).
        "drift": None,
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
    interrupted = _resolve_leftover(paths, target, result)
    if interrupted is not None:
        return interrupted
    try:
        ctx = target_context(paths, target)
    except (InventoryError, UpdateError, StateError) as e:
        return fail_result(paths, target, result, f"inventory_failed: {e}")
    if not ctx.services:
        # Build-only: nothing to probe or pull. no_change, with a fresh
        # timestamp, neither failed nor stale.
        log_operation(_COMPONENT, f"No image: services in {target.name} (build-only) — "
                      f"nothing to pull", paths, project=target.name)
        return no_change(paths, target, result, {})
    result["previous_digests"] = approved_digests(ctx.ledger, ctx.services)
    try:
        planned, steps = plan(paths, target, ctx, dry_run=False)
    except PullError as e:
        return fail_result(paths, target, result, f"pull_failed: {e}")
    except (DockerError, StateError) as e:
        return fail_result(paths, target, result, f"inventory_failed: {e}")
    result["plan"] = steps
    log_operation(_COMPONENT, f"Plan for {target.name}: " + "; ".join(
        f"{s.service} {s.kind.value}" for s in steps), paths, project=target.name,
        detail={"plan": [{"service": s.service, "kind": s.kind.value, "digest": s.digest,
                          "detail": s.detail} for s in steps]})
    _push_drift(paths, target, result, steps)
    blocked = blocking(steps)
    if blocked is not None and blocked.startswith("probe_failed"):
        return fail_result(paths, target, result, blocked)
    try:
        _record(paths, target, ctx.ledger, planned)
    except Exception as e:  # noqa: BLE001 — the ledger or render failed; nothing recreated
        return fail_result(paths, target, result, f"ledger_failed: {type(e).__name__}: {e}")
    if blocked is not None:
        return fail_result(paths, target, result, blocked)
    changes = to_apply(steps)
    if not changes:
        log_operation(_COMPONENT, f"No digest to apply for {target.name}", paths,
                      project=target.name)
        return no_change(paths, target, result, approved_digests(planned, ctx.services))
    return apply_changes(paths, target, result, replace(ctx, ledger=planned), changes, _now())


def apply_digests(paths: BoxPaths, target: UpdateTarget, digests: Mapping[str, str],
                  how: How) -> dict[str, Any]:
    """Apply `digests` ({service: digest}) to the target now, approved by
    `how`, through the same pull, backup, recreate, health and rollback
    path as the nightly gate. The caller holds the project lock (a user
    project). Returns the result, persisted like a container-update run."""
    result = _new_result(target)
    interrupted = _resolve_leftover(paths, target, result)
    if interrupted is not None:
        return interrupted
    try:
        ctx = target_context(paths, target)
    except (InventoryError, UpdateError, StateError) as e:
        return fail_result(paths, target, result, f"inventory_failed: {e}")
    result["previous_digests"] = approved_digests(ctx.ledger, ctx.services)
    return apply_changes(paths, target, result, ctx,
                         {s: (d, how) for s, d in digests.items()}, _now())


def _resolve_leftover(paths: BoxPaths, target: UpdateTarget,
                      result: dict[str, Any]) -> dict[str, Any] | None:
    """An earlier update of the target left its in-flight record: put back
    the previous approvals no newer approval has superseded, render,
    recreate on them (local images only: nothing is pulled) and wait for
    health. The run then changes nothing more; its result reports what
    happened. None when there is no record, or when everything in it was
    superseded (the record goes and the run carries on)."""
    try:
        record = read_inflight(paths, target.name)
    except StateError as e:
        return fail_result(paths, target, result, f"interrupted: {e}")
    if record is None:
        return None
    when = f"an update of {target.name} was interrupted at {to_z(record.started_at)}"
    try:
        undo = undo_interrupted(paths, record)
        if not undo.restored:
            log_warning(_COMPONENT, f"{when}; " + "; ".join(undo.superseded), paths,
                        project=target.name)
            return None
        _check_tags(undo)
        render(paths, target)
        ctx = target_context(paths, target)
        recreate(paths, target)
        healthy, unhealthy = wait_healthy(target.name, list(ctx.services), ctx.one_shots)
        clear_inflight(paths, target.name)
    except Exception as e:  # noqa: BLE001 — reported; the record stays for the next run
        return fail_result(paths, target, result, (
            f"interrupted: {when}, and its previous approvals could not be put back "
            f"({type(e).__name__}: {e}). Run `{restore_command(paths, target)}`"))
    text = f"{when}; restored {', '.join(undo.restored)}"
    if undo.superseded:
        text += "; " + "; ".join(undo.superseded)
    if not healthy:
        text += f", but it did not come back healthy: unhealthy: {','.join(unhealthy)}"
    log_warning(_COMPONENT, text, paths, project=target.name)
    result["recreated"] = True
    result["previous_digests"] = approved_digests(ctx.ledger, ctx.services)
    return fail_result(paths, target, result, f"interrupted: {text}")


def _check_tags(undo: Undo) -> None:
    """A service restored to not yet identified runs its tag again, which
    must still name the image it ran: nothing is pulled to make it so."""
    for svc, ref, image_id in undo.tags:
        image = docker_containers.local_image(ref)
        if image is None or image.image_id != image_id:
            raise StateError(f"{svc} was not yet identified before the interrupted update, "
                             f"and {ref} no longer names the image it ran ({image_id}) here")


def _push_drift(paths: BoxPaths, target: UpdateTarget, result: dict[str, Any],
                steps: tuple[Step, ...]) -> None:
    """Push the target's digest drift once per episode: when the drift
    found differs from what the last push said (target state `drift`)."""
    drift = sorted(f"{s.service}: {s.detail}" for s in steps if s.kind is StepKind.DRIFT)
    result["drift"] = drift
    if not drift:
        return
    try:
        state = read_target_state(paths, target.name) or {}
    except TargetStateError:
        state = {}
    if state.get("drift") == drift:
        return
    title, body = drift_message(target.name, steps, restore_command(paths, target))
    notify(paths, title, body, component=_COMPONENT,
           project=None if target.is_caddy else target.name, priority=0)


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
        render(paths, target)
