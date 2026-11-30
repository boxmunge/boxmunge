# SPDX-License-Identifier: Apache-2.0
"""The operate decisions on a project's registry services: pin, unpin, approve.

A pin holds a service at its approved digest: the nightly gate no longer
applies a new digest to it, and marks one that would have applied PENDING
instead. The pin record names the digest approved when it was made. unpin
removes the pin, and the service is back under the first-seen cooldown.

approve applies, now, the pending digest of each held service (or of the
one named): the digest the gate would have applied were the service not
held, which is the newest digest that has soaked (with the cooldown off,
the newest seen). A digest still soaking is not pending, so pin then
approve is no way around the cooldown, and approve refuses a service that
is not held: container-update applies its digests itself, and skipping its
cooldown is the operator's `skip-cooldown`. The apply goes through
container_update.apply_digests (`how=approve`): pull by digest, backup,
recreate, health and rollback, the gate's own path. Digest drift, a
quarantine, a pause or a health-monitor stop refuses it first.

These are cores: the job worker holds the project lock (lock order:
project, then the decision-write lock, then the ledger lock). Each prints
what it did and returns an exit status; every refusal is an `ERROR:` line
on stderr naming the next command.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge import docker_containers
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.config import load_config
from boxmunge.container_update import apply_digests
from boxmunge.container_update_targets import UpdateTarget, build_project_target
from boxmunge.docker import DockerError
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.image_pins import read_pins
from boxmunge.lifecycle import is_blocked
from boxmunge.log import log_operation
from boxmunge.state import StateError
from boxmunge.supply_chain.cooldown import candidates, clears_at, newest_soaked, soaking
from boxmunge.supply_chain.decisions import Decision, pinned_services, update_decisions
from boxmunge.supply_chain.drift import find_digest_drift
from boxmunge.supply_chain.ledger import Entry, Ledger, Seen, read_ledger
from boxmunge.supply_chain.timestamps import to_z
from boxmunge.ulid import generate_ulid

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "supply-chain"


class _Refused(Exception):
    """A decision refused; the text is the ERROR line."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _error(text: str) -> int:
    print(f"ERROR: {text}", file=sys.stderr)
    return 1


def _target(paths: BoxPaths, project: str) -> UpdateTarget | None:
    """The project as container-update sees it; None when container updates
    are off for it. Raises _Refused when it cannot be read."""
    try:
        config = load_config(paths, reads=("container_updates", "security"))
        return build_project_target(paths, config, paths.project_dir(project))
    except PROJECT_INPUT_ERRORS as e:
        raise _Refused(f"cannot read {project}: {e}") from e


def _updated_target(paths: BoxPaths, project: str) -> UpdateTarget:
    target = _target(paths, project)
    if target is None:
        raise _Refused(f"container updates are off for {project} "
                       f"(container_updates.enabled: false), so no new digest waits for "
                       f"an approval; a deploy approves what it runs")
    return target


def _drift(paths: BoxPaths, project: str, ledger: Ledger) -> tuple[str, ...]:
    """The project's digest drift, one text per drifted container."""
    try:
        found = find_digest_drift(ledger, docker_containers.project_containers(project),
                                  pins=read_pins(paths, project))
    except (DockerError, StateError) as e:
        raise _Refused(f"cannot check {project} for digest drift: {e}") from e
    return tuple(f"{d.service}: container {d.container} runs {d.running_image_id}, not "
                 f"{d.approved_digest}" for d in found)


def _service_entry(paths: BoxPaths, project: str, service: str) -> Entry:
    entry = read_ledger(paths, project).services.get(service)
    if entry is None:
        raise _Refused(f"{project} has no registry service {service} in "
                       f"{paths.supply_chain_ledger(project)}; `boxmunge supply-chain "
                       f"{project}` lists its services")
    if entry.approved is None:
        raise _Refused(f"{project}/{service} is not yet identified, so there is no approved "
                       f"digest to hold it at; the next container-update identifies it")
    if entry.approved.how == "compose":
        raise _Refused(f"{project}/{service} is pinned already: its compose file names the "
                       f"digest, and only a deploy moves it")
    return entry


def pin_locked(paths: BoxPaths, project: str, service: str, reason: str, actor: str) -> int:
    """Hold `service` at its approved digest."""
    try:
        entry = _service_entry(paths, project, service)
        assert entry.approved is not None
        decision = Decision(
            id=generate_ulid(), kind="pin", project=project, service=service,
            repository=entry.repository, digest=entry.approved.digest, identity=None,
            reason=reason.strip(), attestation=None, actor=actor, created_at=_now())

        def add(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            if any(d.kind == "pin" and d.service == service for d in decisions):
                raise _Refused(f"{project}/{service} is already pinned; "
                               f"`boxmunge supply-chain unpin {project} {service}` releases it")
            return (*decisions, decision)
        update_decisions(paths, project, add)
    except _Refused as e:
        return _error(str(e))
    except ValueError as e:
        return _error(f"cannot pin {project}/{service}: {e}")
    log_operation(COMPONENT, f"Pinned {project}/{service} at {decision.digest}", paths,
                  project=project, detail={"service": service, "digest": decision.digest,
                                           "reason": decision.reason, "actor": actor})
    print(f"Pinned {project}/{service} at {decision.digest}. A new digest waits for "
          f"`boxmunge supply-chain approve {project} {service}`.")
    return 0


def unpin_locked(paths: BoxPaths, project: str, service: str, actor: str) -> int:
    """Release the pin of `service`: it is back under the cooldown."""
    try:
        target = _target(paths, project)

        def remove(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            kept = tuple(d for d in decisions if not (d.kind == "pin" and d.service == service))
            if kept == decisions:
                raise _Refused(f"{project}/{service} is not pinned; `boxmunge supply-chain "
                               f"{project}` shows which services are")
            return kept
        update_decisions(paths, project, remove)
    except _Refused as e:
        return _error(str(e))
    log_operation(COMPONENT, f"Unpinned {project}/{service}", paths, project=project,
                  detail={"service": service, "actor": actor})
    if target is None:
        print(f"Unpinned {project}/{service}. Container updates are off for {project} "
              f"(container_updates.enabled: false): a deploy moves it.")
    elif target.cooldown_hours:
        print(f"Unpinned {project}/{service}: container-update applies its new digests "
              f"after the {target.cooldown_hours}h cooldown.")
    else:
        print(f"Unpinned {project}/{service}: container-update applies its new digests as "
              f"soon as it sees them (the cooldown is off).")
    return 0


def _pending(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The digest the gate would apply were the service not held."""
    if hours == 0:
        return max(candidates(entry), key=lambda s: s.first_seen, default=None)
    return newest_soaked(entry, now, hours)


def _not_held(project: str, service: str, entry: Entry, now: datetime, hours: int) -> str:
    waiting = soaking(entry, now, hours) if hours else None
    if waiting is not None:
        return (f"{service} is not pinned: it is in cooldown until "
                f"{to_z(clears_at(waiting, hours))} and container-update applies it then. "
                f"The operator can apply it now with: boxmunge supply-chain skip-cooldown "
                f"{project} {service} --reason ...")
    return (f"{service} is not pinned: container-update applies its new digests itself once "
            f"they clear the cooldown, so nothing waits for an approval")


def _nothing(project: str, held: list[tuple[str, Entry]], now: datetime, hours: int) -> str:
    notes = []
    for service, entry in held:
        waiting = soaking(entry, now, hours) if hours else None
        if waiting is not None:
            notes.append(f"{service}: {waiting.digest} is in cooldown until "
                         f"{to_z(clears_at(waiting, hours))}; approve it then")
    text = f"nothing to approve for {project}: no held service has a new digest that " \
           f"cleared the cooldown"
    return "; ".join([text, *notes]) if notes else text


def approve_locked(paths: BoxPaths, project: str, service: str | None, actor: str) -> int:
    """Apply the pending digest of each held service, or of `service`."""
    now = _now()
    try:
        block = is_blocked(project, paths)
        if block:
            raise _Refused(f"{project} is {block.reason.value}: nothing is recreated until "
                           f"that ends")
        if is_monitor_stopped(project, paths):
            raise _Refused(f"{project} was stopped by the health monitor; "
                           f"`boxmunge recover {project}` first")
        target = _updated_target(paths, project)
        hours = target.cooldown_hours
        ledger = read_ledger(paths, project)
        held = pinned_services(paths, project)
        if service is not None:
            entry = _service_entry(paths, project, service)
            if service not in held:
                raise _Refused(_not_held(project, service, entry, now, hours))
            names = [service]
        else:
            names = sorted(held & set(ledger.services))
        entries = [(name, ledger.services[name]) for name in names]
        pending = {name: seen.digest for name, entry in entries
                   if (seen := _pending(entry, now, hours)) is not None}
        if not pending:
            raise _Refused(_nothing(project, entries, now, hours))
        drift = _drift(paths, project, ledger)
        if drift:
            raise _Refused(f"{project} has digest drift, so nothing is approved: "
                           f"{'; '.join(drift)}. `boxmunge supply-chain {project}` shows it")
    except _Refused as e:
        return _error(str(e))
    except StateError as e:
        return _error(str(e))
    result = apply_digests(paths, target, pending, how="approve")
    log_operation(COMPONENT, f"Approve {project}: {result['status']}", paths,
                  project=project, detail={"digests": pending, "actor": actor,
                                           "reason": result.get("reason")})
    if result["status"] != "succeeded":
        return _error(f"approving {', '.join(f'{s} {d}' for s, d in sorted(pending.items()))} "
                      f"for {project} failed: {result.get('reason')}")
    for name, digest in sorted(pending.items()):
        print(f"Approved {project}/{name} at {digest}; it stays pinned.")
    return 0
