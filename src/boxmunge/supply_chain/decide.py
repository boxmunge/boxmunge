# SPDX-License-Identifier: Apache-2.0
"""The operate decisions on a project's registry services: pin, unpin, approve.

A pin holds a service at its approved digest: the nightly gate no longer
applies a new digest to it, and marks one that would have applied PENDING
instead. The pin record's digest is the one approved when it was made
(history; the ledger says what runs). unpin removes the pin, and the
service is back under the first-seen cooldown.

approve applies, now, the pending digest of each held service (or of the
one named): the digest the gate would have applied were the service not
held. A service is held when it is pinned, and every registry service is
held under the project's manual update stance (supply_chain.stance).
approve probes each held service's tag (no pull), records what it saw in
the ledger as the gate does, and judges by the gate's own
gate.verify_candidate and gate.pick_digest: the digest the tag names now
when its publisher's signature checks (recorded, as the gate records it),
else the newest digest that has soaked or, with the cooldown off, the
digest the tag names now. A failed signature check is printed and the
digest waits out the cooldown, as in the gate. A digest still soaking is
not pending,
so pin then approve is no way around the cooldown, and approve refuses a
service that is not held: container-update applies its digests itself, and
skipping its cooldown is the operator's `skip-cooldown`. The apply goes
through container_update.apply_digests (`how=approve`): pull by digest,
backup, recreate, health and rollback, the gate's own path.

Refused first, each naming the next command: a project not deployed yet,
container updates off (the box's switch or the project's), a quarantine,
pause or migration (lifecycle.Block), a health-monitor stop, an
interrupted update's in-flight record (container-update resolves it), a
probe failure, and digest drift.

These are cores: the job worker holds the project lock (lock order:
project, then the decision-write lock, then the ledger lock). Each prints
what it did and returns an exit status; every refusal is an `ERROR:` line
on stderr.
"""
from __future__ import annotations

import sys
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.config import load_config
from boxmunge.container_update import apply_digests, image_services
from boxmunge.container_update_targets import UpdateTarget, build_project_target
from boxmunge.deployed_inventory import InventoryError
from boxmunge.docker import DockerError
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.image_pins import read_pins
from boxmunge.lifecycle import is_blocked
from boxmunge.log import log_operation
from boxmunge.project_inventory import Inventory, classify
from boxmunge.state import StateError
from boxmunge.supply_chain.cooldown import (
    clears_at, left_text, named_now, newest_soaked, soaking, withdrawn, withdrawn_text,
)
from boxmunge.supply_chain.decisions import Decision, update_decisions
from boxmunge.supply_chain.drift import find_digest_drift
from boxmunge.supply_chain.gate import pick_digest, verify_candidate
from boxmunge.supply_chain.inflight import read_inflight
from boxmunge.supply_chain.ledger import Entry, Ledger, observe, read_ledger, update_ledger
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest
from boxmunge.supply_chain.signatures import signature_check
from boxmunge.supply_chain.stance import MANUAL, Held, held
from boxmunge.supply_chain.timestamps import to_z
from boxmunge.ulid import generate_ulid
from boxmunge.cmd_hint import cmd_hint

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "supply-chain"


class Refused(Exception):
    """A decision refused; the text is the ERROR line."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def error(text: str) -> int:
    print(f"ERROR: {text}", file=sys.stderr)
    return 1


def _config(paths: BoxPaths) -> dict[str, Any]:
    return load_config(paths, reads=("container_updates", "security"))


def _probe(ref: str) -> str:
    return probe_digest(ref)


def updates_target(paths: BoxPaths, project: str) -> tuple[UpdateTarget | None, str | None]:
    """The project as container-update sees it, or None and why container
    updates are off for it (the box's switch, or the project's). Raises
    Refused when it is not deployed yet or cannot be read."""
    try:
        if classify(project, paths) is Inventory.AWAITING:
            raise Refused(f"{project} is not deployed yet: upload a release and run "
                           f"`{cmd_hint('prod-deploy ' + project)}`; its first deploy records its "
                           f"digests")
        config = _config(paths)
        if config.get("container_updates", {}).get("enabled", True) is False:
            return None, (f"container updates are off for the box (container_updates."
                          f"enabled: false in {paths.config_file})")
        target = build_project_target(paths, config, paths.project_dir(project))
    except PROJECT_INPUT_ERRORS as e:
        raise Refused(f"cannot read {project}: {e}") from e
    if target is None:
        return None, (f"container updates are off for {project} (container_updates."
                      f"enabled: false in {paths.project_manifest(project)})")
    return target, None


def _declared(target: UpdateTarget) -> frozenset[str]:
    """The registry services the project's deployed model declares now
    (container-update's own inventory). A service only a stale ledger
    entry names is not among them."""
    try:
        return frozenset(image_services(target))
    except InventoryError as e:
        raise Refused(f"cannot list the services of {target.name}: {e}") from e


def drift_texts(paths: BoxPaths, project: str, ledger: Ledger) -> tuple[str, ...]:
    """The project's digest drift, one text per drifted container."""
    try:
        found = find_digest_drift(ledger, docker_containers.project_containers(project),
                                  pins=read_pins(paths, project))
    except (DockerError, StateError) as e:
        raise Refused(f"cannot check {project} for digest drift: {e}") from e
    return tuple(f"{d.service}: container {d.container} runs {d.running_image_id}, not "
                 f"{d.approved_digest}" for d in found)


def service_entry(paths: BoxPaths, project: str, service: str) -> Entry:
    entry = read_ledger(paths, project).services.get(service)
    if entry is None:
        raise Refused(f"{project} has no registry service {service} in "
                       f"{paths.supply_chain_ledger(project)}; `{cmd_hint(f'supply-chain {project}')}` "
                       f"lists its services")
    if entry.approved is None:
        raise Refused(f"{project}/{service} is not yet identified, so there is no approved "
                       f"digest to hold it at; the next container-update identifies it")
    if entry.approved.how == "compose":
        raise Refused(f"{project}/{service} is pinned already: its compose file names the "
                       f"digest, and only a deploy moves it")
    return entry


def pin_locked(paths: BoxPaths, project: str, service: str, reason: str, actor: str) -> int:
    """Hold `service` at its approved digest."""
    try:
        entry = service_entry(paths, project, service)
        assert entry.approved is not None
        decision = Decision(
            id=generate_ulid(), kind="pin", project=project, service=service,
            repository=entry.repository, digest=entry.approved.digest, identity=None,
            reason=reason.strip(), attestation=None, actor=actor, created_at=_now())

        def add(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            if any(d.kind == "pin" and d.service == service for d in decisions):
                raise Refused(f"{project}/{service} is already pinned; "
                               f"`{cmd_hint(f'supply-chain unpin {project} {service}')}` releases it")
            return (*decisions, decision)
        update_decisions(paths, project, add)
    except (Refused, StateError) as e:
        return error(str(e))
    except ValueError as e:
        return error(f"cannot pin {project}/{service}: {e}")
    log_operation(COMPONENT, f"Pinned {project}/{service} at {decision.digest}", paths,
                  project=project, detail={"service": service, "digest": decision.digest,
                                           "reason": decision.reason, "actor": actor})
    print(f"Pinned {project}/{service} at {decision.digest}. A new digest waits for "
          f"`{cmd_hint(f'supply-chain approve {project} {service}')}`.")
    return 0


def _no_pin_to_release(paths: BoxPaths, project: str, service: str) -> str:
    entry = read_ledger(paths, project).services.get(service)
    if entry is not None and entry.approved is not None and entry.approved.how == "compose":
        return (f"{project}/{service} is pinned by its compose file, which names the "
                f"digest: there is no pin to release, and only a deploy moves it")
    return (f"{project}/{service} is not pinned; `{cmd_hint(f'supply-chain {project}')}` "
            f"shows which services are")


def unpin_locked(paths: BoxPaths, project: str, service: str, actor: str) -> int:
    """Release the pin of `service`: it is back under the cooldown."""
    removed: list[Decision] = []
    try:
        target, off = updates_target(paths, project)

        def remove(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            removed.clear()
            removed.extend(d for d in decisions if d.kind == "pin" and d.service == service)
            if not removed:
                raise Refused(_no_pin_to_release(paths, project, service))
            return tuple(d for d in decisions if d not in removed)
        update_decisions(paths, project, remove)
    except (Refused, StateError) as e:
        return error(str(e))
    log_operation(COMPONENT, f"Unpinned {project}/{service}", paths, project=project,
                  detail={"service": service, "actor": actor, "pins": [
                      {"actor": d.actor, "reason": d.reason, "digest": d.digest,
                       "created_at": to_z(d.created_at)} for d in removed]})
    if target is None:
        print(f"Unpinned {project}/{service}, but {off}: nothing moves it until a deploy, "
              f"or until container updates are turned back on.")
    elif target.update_stance == "manual":
        print(f"Unpinned {project}/{service}, but {project} has the {MANUAL}: a new digest "
              f"still waits for `{cmd_hint(f'supply-chain approve {project} {service}')}`.")
    elif target.cooldown_hours:
        print(f"Unpinned {project}/{service}: container-update applies its new digests "
              f"after the {target.cooldown_hours}h cooldown.")
    else:
        print(f"Unpinned {project}/{service}: the cooldown is off, so container-update "
              f"applies the digest its tag names at its next run.")
    return 0


def _not_held(project: str, service: str, entry: Entry, now: datetime, hours: int) -> str:
    if hours == 0:
        return (f"{service} is not pinned: the cooldown is off, so container-update applies "
                f"the digest its tag names at its next run; nothing waits for an approval")
    if (waiting := soaking(entry, now, hours)) is not None:
        return (f"{service} is not pinned: it is in cooldown until "
                f"{to_z(clears_at(waiting, hours))} and container-update applies it then. "
                f"The operator can apply it now with: "
                f"{cmd_hint(f'supply-chain skip-cooldown {project} {service} --reason ...')}")
    if (done := newest_soaked(entry, now, hours)) is not None \
            and done.digest != named_now(entry):
        return f"{service} is not pinned: {left_text(done)}; nothing waits for an approval"
    if done is not None:
        return (f"{service} is not pinned: {done.digest} has cleared the cooldown and "
                f"container-update applies it at its next run; nothing waits for an approval")
    return (f"{service} is not pinned: container-update applies its new digests itself once "
            f"they clear the cooldown; nothing waits for an approval")


def _soaking_notes(entries: Iterable[tuple[str, Entry]], now: datetime,
                   hours: int) -> list[str]:
    """One note per held service with a digest still in cooldown."""
    if hours == 0:
        return []
    return [f"{service}: {waiting.digest} is in cooldown until "
            f"{to_z(clears_at(waiting, hours))}; approve it then"
            for service, entry in entries if (waiting := soaking(entry, now, hours))]


def _observed(paths: BoxPaths, project: str, names: list[str],
              now: datetime) -> tuple[Ledger, dict[str, str]]:
    """Probe each service's tag and record what it saw, as the gate does.
    Returns the ledger and {service: probed digest}. Any probe failure
    refuses and records nothing."""
    ledger = read_ledger(paths, project)
    probed: dict[str, str] = {}
    for name in names:
        try:
            probed[name] = _probe(ledger.services[name].ref)
        except (ProbeError, ValueError) as e:
            raise Refused(f"probe_failed: {name}: {e}; nothing is approved") from e

    def record(current: Ledger) -> Ledger:
        services = dict(current.services)
        for name, digest in probed.items():
            services[name] = observe(services[name], digest, now)
        return replace(current, services=services)
    return update_ledger(paths, project, record), probed


def _refuse_blocked(paths: BoxPaths, project: str) -> None:
    block = is_blocked(project, paths)
    if block:
        log_operation(COMPONENT, f"Refused to approve for {block.reason.value} project "
                      f"'{project}'", paths, project=project)
        raise Refused(block.refuse_message)
    if is_monitor_stopped(project, paths):
        log_operation(COMPONENT, f"Refused to approve for '{project}': stopped by the "
                      f"health monitor", paths, project=project)
        raise Refused(f"{project} was stopped by the health monitor: `{cmd_hint(f'recover {project}')}` "
                       f"restarts it, then approve")


def _plan(paths: BoxPaths, project: str, service: str | None,
          now: datetime) -> tuple[UpdateTarget, Held, dict[str, str], list[str]]:
    """The target, its holds, {service: pending digest} and the soaking notes."""
    target, off = updates_target(paths, project)
    if target is None:
        raise Refused(f"{off}, so no new digest waits for an approval; a deploy "
                       f"approves what it runs")
    _refuse_blocked(paths, project)
    hours = target.cooldown_hours
    holds = held(paths, project, target.update_stance)
    if service is not None:
        entry = service_entry(paths, project, service)
        if service not in holds:
            raise Refused(_not_held(project, service, entry, now, hours))
        names = [service]
    else:
        ledger = read_ledger(paths, project)
        declared = _declared(target)
        names = sorted(n for n, e in ledger.services.items()
                       if n in holds and n in declared and e.approved is not None
                       and e.approved.how != "compose")
    if not names:
        raise Refused(f"nothing to approve for {project}: no service is pinned "
                       f"(`{cmd_hint(f'supply-chain pin {project} <service> --reason ...')}`)"
                       if not holds.manual else
                       f"nothing to approve for {project}: under the {MANUAL} it has no "
                       f"identified registry service")
    record = read_inflight(paths, project)
    if record is not None:
        raise Refused(f"an update of {project} was interrupted at "
                       f"{to_z(record.started_at)} ({paths.supply_chain_inflight(project)}): "
                       f"`{cmd_hint(f'container-update {project}')}` puts its previous approvals "
                       f"back; approve after that")
    ledger, probed = _observed(paths, project, names, now)
    check = signature_check(paths, project, now)
    pending, signed, notes = {}, {}, []
    for name in names:
        entry = ledger.services[name]
        verification, warning = verify_candidate(entry, probed[name], hours=hours,
                                                 check=check)
        if warning is not None:
            notes.append(f"{name}: {warning}")
        pick = pick_digest(entry, probed[name], now=now, hours=hours,
                           verified=lambda d, v=verification: v is not None and v.digest == d)
        if pick is None and (gone := withdrawn(entry, now, hours, probed[name])) is not None:
            notes.append(f"{name}: {withdrawn_text(gone)}")
        if pick is not None:
            pending[name] = pick[0]
            if verification is not None and pick[0] == verification.digest:
                signed[name] = verification   # approve applies it: record it
    if signed:
        ledger = update_ledger(paths, project, lambda current: replace(
            current, services={**current.services, **{
                n: replace(current.services[n], verified=v) for n, v in signed.items()}}))
    entries = [(name, ledger.services[name]) for name in names]
    notes += _soaking_notes(((n, e) for n, e in entries if n not in pending), now, hours)
    if not pending:
        why = ("the cooldown is off, and no held service's tag names a digest newer than "
               "its approved one" if hours == 0 else
               "no held service has a new digest that cleared the cooldown")
        raise Refused("; ".join([f"nothing to approve for {project}: {why}", *notes]))
    drift = drift_texts(paths, project, ledger)
    if drift:
        raise Refused(f"{project} has digest drift, so nothing is approved: "
                       f"{'; '.join(drift)}. `{cmd_hint(f'supply-chain {project}')}` shows it")
    return target, holds, pending, notes


def approve_locked(paths: BoxPaths, project: str, service: str | None, actor: str) -> int:
    """Apply the pending digest of each held service, or of `service`."""
    try:
        target, holds, pending, notes = _plan(paths, project, service, _now())
    except (Refused, StateError) as e:
        return error(str(e))
    result = apply_digests(paths, target, pending, how="approve")
    log_operation(COMPONENT, f"Approve {project}: {result['status']}", paths,
                  project=project, detail={"digests": pending, "actor": actor,
                                           "reason": result.get("reason")})
    for note in notes:
        print(note)
    if result["status"] != "succeeded":
        return error(f"approving {', '.join(f'{s} {d}' for s, d in sorted(pending.items()))} "
                      f"for {project} failed: {result.get('reason')}")
    for name, digest in sorted(pending.items()):
        print(f"Approved {project}/{name} at {digest}; it stays held ({holds.why(name)}).")
    return 0
