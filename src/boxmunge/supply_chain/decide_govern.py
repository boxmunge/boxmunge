# SPDX-License-Identifier: Apache-2.0
"""The operator's govern decisions on a project's registry services:
skip-cooldown and accept-drift.

skip-cooldown applies, now, the digest a service's cooldown is holding:
the newest digest the ledger has seen that is still soaking. There is no
new probe, so what is applied is what the operator was shown (the
quarantine alert, the supply-chain view). Without a service it takes every
soaking service that is not pinned. A pinned service is refused: its
digests wait for `approve` once soaked, or for an unpin. The digest goes
through container_update.apply_digests (`how=skip_cooldown`): pull by
digest, backup, recreate, health check and rollback. A digest whose
publisher signature checks (gate.verify_candidate, as the gate checks it;
the Verification is recorded) is approved `how=verified` instead; a failed
check is printed and the digest is skipped past the cooldown as asked. With
`digest` (one service only) it is a compare-and-set: the digest it would
apply must be that one.

A CVE-quarantined project cannot be recreated, and container-update
applies nothing to it, so skip-cooldown is its way out (spec decision 5).
It records the approval, pulls by digest and renders the overlay, and
starts nothing. `boxmunge security resume` then rescans what the overlay
starts and lifts the quarantine if that image clears it. On a quarantined
project a digest that has soaked is taken too, approved `how=cooldown`,
since nothing else would apply it. Its drift check leaves out a stopped
container of a service whose approved digest a skip-cooldown set: nothing
has started it since (a quarantine starts nothing), and the lift's `up`
recreates it on the approved digest. So the alert's one command, which
names no service, can be run again for a digest seen later. An open
install refuses it, as a paused, migrating or monitor-stopped project
does, each with the command that resolves it.

accept-drift records what a drifted service runs now as its approved
digest (`how=accept_drift`), through apply_digests. Without a service it
accepts every drifted service. A named service is refused while another
service also drifts, because the recreate would put that one back on its
approved digest without saying so. It is a compare-and-set against what
the operator was shown: the drift lines the nightly push sent (the
container-update target state `drift`) must be exactly the drift found
now. A running image with no registry digest for the service's repository
(built or loaded on this box) is refused, naming the redeploy.

Each decision is one record per service, written before the apply. These
are cores: the job worker holds the project lock (lock order: project,
then the decision-write lock, then the ledger lock). Each prints what it
did and returns an exit status. Every refusal is an `ERROR:` line on
stderr.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge import docker_containers
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.container_update import apply_digests
from boxmunge.container_update_apply import render, restore_command
from boxmunge.container_update_targets import (
    TargetStateError, UpdateTarget, read_target_state,
)
from boxmunge.docker import DockerError
from boxmunge.docker_containers import ProjectContainer
from boxmunge.image_pins import read_pins
from boxmunge.lifecycle import BlockReason, is_blocked
from boxmunge.log import log_operation
from boxmunge.run_as import RunAsError
from boxmunge.state import StateError
from boxmunge.supply_chain import decide
from boxmunge.supply_chain.cooldown import left_text, named_now, newest_soaked, soaking
from boxmunge.supply_chain.decide import Refused, error
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.cmd_hint import cmd_hint
from boxmunge.release_txn import load_txn, start_refusal
from boxmunge.supply_chain.decisions import (
    Decision, pinned_services, read_decisions, update_decisions,
)
from boxmunge.supply_chain.drift import DigestDrift, find_digest_drift
from boxmunge.supply_chain.gate import (
    PullError, drift_step, pull_by_digest, verify_candidate,
)
from boxmunge.supply_chain.identity import Unconfirmed, registry_identified
from boxmunge.supply_chain.inflight import read_inflight
from boxmunge.supply_chain.ledger import (
    How, Ledger, Verification, approve, read_ledger, update_ledger,
)
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.registry_probe import probe_digest
from boxmunge.supply_chain.signatures import signature_check
from boxmunge.supply_chain.timestamps import to_z
from boxmunge.ulid import generate_ulid
from boxmunge.user_drift import guard_pull

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "supply-chain"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _probe(ref: str) -> str:
    return probe_digest(ref)


def _short(digest: str) -> str:
    return digest[:19]


def _target(paths: BoxPaths, project: str, verb: str) -> UpdateTarget:
    target, off = decide.updates_target(paths, project)
    if target is None:
        raise Refused(f"{off}, and {verb} applies through container-update's own path: "
                      f"turn container updates back on for it first")
    return target


def _quarantined(paths: BoxPaths, project: str, verb: str, *,
                 quarantine_ok: bool) -> bool:
    """Whether the project is CVE-quarantined (allowed only when
    `quarantine_ok`). Any other block, or a health-monitor stop, refuses."""
    block = is_blocked(project, paths)
    if block is not None and not (quarantine_ok and block.reason is BlockReason.QUARANTINED):
        log_operation(COMPONENT, f"Refused to {verb} for {block.reason.value} project "
                      f"'{project}'", paths, project=project)
        raise Refused(block.refuse_message)
    if is_monitor_stopped(project, paths):
        raise Refused(f"{project} was stopped by the health monitor: `{cmd_hint(f'recover {project}')}` "
                      f"restarts it, then {verb}")
    if block is not None:
        try:
            txn = load_txn(paths, project)
        except ReleaseStateError as e:
            raise Refused(str(e)) from e
        if txn is not None:
            raise Refused(start_refusal(paths, project, txn, None))
    record = read_inflight(paths, project)
    if record is not None:
        raise Refused(f"an update of {project} was interrupted at "
                      f"{to_z(record.started_at)} ({paths.supply_chain_inflight(project)}): "
                      f"`{cmd_hint(f'container-update {project}')}` puts its previous approvals "
                      f"back; {verb} after that")
    return block is not None


def _record(paths: BoxPaths, project: str, kind: str, ledger: Ledger,
            digests: dict[str, str], reason: str, actor: str, now: datetime) -> None:
    new = tuple(Decision(
        id=generate_ulid(), kind=kind, project=project, service=svc,
        repository=ledger.services[svc].repository, digest=digest, identity=None,
        reason=reason.strip(), attestation=None, actor=actor, created_at=now)
        for svc, digest in sorted(digests.items()))
    update_decisions(paths, project, lambda decisions: (*decisions, *new))


# --- skip-cooldown ----------------------------------------------------------

def _drift(paths: BoxPaths, project: str, ledger: Ledger, quarantined: bool) -> list[str]:
    """The project's digest drift, one text per drifted container. On a
    quarantined project a stopped container of a service a skip-cooldown
    approved (the decision names the approved digest) is not drift yet."""
    drifted, containers = _drifted(paths, project, ledger)
    skipped = {(d.service, d.digest) for d in read_decisions(paths, project)
               if d.kind == "skip_cooldown"} if quarantined else set()
    return [f"{d.service}: container {d.container} runs {d.running_image_id}, not "
            f"{d.approved_digest}" for drifts in drifted.values() for d in drifts
            if containers[d.container].running or (d.service, d.approved_digest) not in skipped]


def _skip_plan(paths: BoxPaths, project: str, service: str | None, digest: str | None,
               now: datetime, hours: int,
               quarantined: bool) -> dict[str, tuple[str, How]]:
    """{service: (digest, how)} to apply."""
    if digest is not None and service is None:
        raise Refused("a digest to compare against names one service: give the service too")
    if hours == 0:
        raise Refused(f"the cooldown is off for {project} (security.cooldown_hours: 0), "
                      f"so nothing waits in it")
    held = pinned_services(paths, project)
    ledger = read_ledger(paths, project)
    if service is not None:
        decide.service_entry(paths, project, service)
        if service in held:
            raise Refused(f"{project}/{service} is pinned: a new digest waits for "
                          f"`{cmd_hint(f'supply-chain approve {project} {service}')}` once it has "
                          f"soaked, or `{cmd_hint(f'supply-chain unpin {project} {service}')}` "
                          f"releases it")
        names = [service]
    else:
        names = sorted(n for n, e in ledger.services.items() if n not in held
                       and e.approved is not None and e.approved.how != "compose")
    plan: dict[str, tuple[str, How]] = {}
    signed: dict[str, Verification] = {}
    check = signature_check(paths, project, now)
    for name in names:
        entry = ledger.services[name]
        if (waiting := soaking(entry, now, hours)) is not None:
            verification, warning = verify_candidate(
                entry, waiting.digest, hours=hours, check=check)
            if warning is not None:
                print(f"{name}: {warning}; skipping its cooldown as asked")
            if verification is not None:
                signed[name] = verification
            plan[name] = (waiting.digest, "verified" if verification else "skip_cooldown")
        elif quarantined and (done := newest_soaked(entry, now, hours)) is not None \
                and done.digest == named_now(entry):   # the rule of the nightly: its tag still names it
            plan[name] = (done.digest, "cooldown")
        elif service is not None:
            done = newest_soaked(entry, now, hours)
            raise Refused(
                f"nothing of {project}/{service} is in cooldown: " + (
                    left_text(done) if done is not None and done.digest != named_now(entry)
                    else f"{done.digest} has cleared it and container-update applies it at "
                         f"its next run" if done is not None else
                    "the ledger has seen no digest newer than the approved one"))
    if not plan:
        raise Refused(f"nothing of {project} is in cooldown" + (
            f" outside its pinned services ({', '.join(sorted(held))})" if held else ""))
    if digest is not None and plan[service][0] != digest:
        raise Refused(f"{project}/{service} would apply {plan[service][0]}, not {digest}: "
                      f"what the cooldown holds changed since it was shown; check "
                      f"`{cmd_hint(f'supply-chain {project}')}`, then run it again")
    drift = _drift(paths, project, ledger, quarantined)
    if drift:
        raise Refused(f"{project} has digest drift, so the cooldown is not skipped: "
                      f"{'; '.join(drift)}. `{cmd_hint(f'supply-chain {project}')}` shows it")
    if signed:   # what passed the signature check is recorded, as the gate records it
        update_ledger(paths, project, lambda current: replace(current, services={
            **current.services, **{n: replace(current.services[n], verified=v)
                                   for n, v in signed.items()}}))
    return plan


def _approve_only(paths: BoxPaths, target: UpdateTarget,
                  plan: dict[str, tuple[str, How]], now: datetime) -> None:
    """Pull, approve and render `plan` without starting anything (a
    quarantined project). Raises Refused; a render failure puts the
    previous approvals back."""
    project = target.name
    before = read_ledger(paths, project)
    refs = {svc: parse_image_ref(before.services[svc].repository).by_digest(digest)
            for svc, (digest, _) in sorted(plan.items())}
    try:
        ids = {svc: pull_by_digest(ref) for svc, ref in refs.items()}
        moved = guard_pull(paths, project, refs,
                           {svc: before.services[svc].image_id for svc in refs},
                           component=COMPONENT)
    except (PullError, ValueError, DockerError, RunAsError) as e:
        raise Refused(f"pull_failed: {e}; nothing is approved") from e
    if moved:
        raise Refused("user_changed: " + "; ".join(f"{s}: {why}" for s, why in moved.items())
                      + "; nothing is approved")

    def approved(ledger: Ledger) -> Ledger:
        services = dict(ledger.services)
        for svc, (digest, how) in plan.items():
            services[svc] = approve(services[svc], digest, how, now, ids[svc])
        return replace(ledger, services=services)

    def put_back(ledger: Ledger) -> Ledger:
        return replace(ledger, services={**ledger.services, **{
            svc: before.services[svc] for svc in plan}})
    update_ledger(paths, project, approved)
    try:
        render(paths, target)
    except Exception as e:  # noqa: BLE001 - the approvals go back, then it is reported
        update_ledger(paths, project, put_back)
        raise Refused(f"render_failed: {e}; the previous approvals are back") from e


def skip_cooldown_locked(paths: BoxPaths, project: str, service: str | None,
                         reason: str, actor: str, digest: str | None = None) -> int:
    """Apply, now, the digest the cooldown holds for `service` (or for
    every soaking service that is not pinned); `digest`: only if it is that."""
    now = _now()
    try:
        target = _target(paths, project, "skip-cooldown")
        quarantined = _quarantined(paths, project, "skip-cooldown", quarantine_ok=True)
        plan = _skip_plan(paths, project, service, digest, now, target.cooldown_hours,
                          quarantined)
        _record(paths, project, "skip_cooldown", read_ledger(paths, project),
                {s: d for s, (d, _) in plan.items()}, reason, actor, now)
        if quarantined:
            _approve_only(paths, target, plan, now)
    except (Refused, StateError) as e:
        return error(str(e))
    except ValueError as e:
        return error(f"cannot skip the cooldown of {project}: {e}")
    detail = {"digests": {s: d for s, (d, _) in plan.items()}, "actor": actor,
              "reason": reason.strip(), "quarantined": quarantined}
    if quarantined:
        log_operation(COMPONENT, f"Skip-cooldown {project}: approved, not started", paths,
                      project=project, detail=detail)
        for svc, (d, _) in sorted(plan.items()):
            print(f"approved {svc} {_short(d)}; run `{cmd_hint(f'security resume {project}')}` "
                  f"to rescan and start it")
        return 0
    # One apply per `how` (skip_cooldown, or verified): apply_digests takes
    # one. A failure names what an earlier apply of this run already moved.
    done: list[str] = []
    for how in sorted({how for _, how in plan.values()}):
        digests = {s: d for s, (d, h) in plan.items() if h == how}
        result = apply_digests(paths, target, digests, how=how)
        log_operation(COMPONENT, f"Skip-cooldown {project}: {result['status']}", paths,
                      project=project, detail={**detail, "how": how,
                                               "result": result.get("reason")})
        if result["status"] != "succeeded":
            applied = (f"; already applied by this run: {', '.join(done)}" if done else
                       "; nothing was applied")
            return error(f"skipping the cooldown of "
                         f"{', '.join(f'{s} {d}' for s, d in sorted(digests.items()))} for "
                         f"{project} failed: {result.get('reason')}{applied}")
        done.extend(f"{s} {d} ({how})" for s, d in sorted(digests.items()))
    for svc, (d, _) in sorted(plan.items()):
        print(f"Applied {project}/{svc} at {d}, skipping its cooldown.")
    return 0


# --- accept-drift -----------------------------------------------------------

def _drifted(paths: BoxPaths, project: str, ledger: Ledger) -> tuple[
        dict[str, list[DigestDrift]], dict[str, ProjectContainer]]:
    try:
        containers = docker_containers.project_containers(project)
        found = find_digest_drift(ledger, containers, pins=read_pins(paths, project))
    except (DockerError, StateError) as e:
        raise Refused(f"cannot check {project} for digest drift: {e}") from e
    by_service: dict[str, list[DigestDrift]] = defaultdict(list)
    for d in found:
        by_service[d.service].append(d)
    return dict(by_service), {c.name: c for c in containers}


def _chosen(project: str, service: str | None,
            drifted: dict[str, list[DigestDrift]]) -> list[str]:
    if not drifted:
        raise Refused(f"{project} has no digest drift: every service runs its approved "
                      f"digest")
    if service is None:
        return sorted(drifted)
    if service not in drifted:
        raise Refused(f"{project}/{service} has no digest drift: it runs its approved "
                      f"digest")
    others = sorted(set(drifted) - {service})
    if others:
        raise Refused(f"{', '.join(others)} of {project} drift{'s' if len(others) == 1 else ''}"
                      f" too, and accepting {service} alone recreates {project}, which "
                      f"would put {'it' if len(others) == 1 else 'them'} back on the approved "
                      f"digest: `{cmd_hint(f'supply-chain accept-drift {project} --reason ...')}` "
                      f"accepts every drifted service, or redeploy to put them all back")
    return [service]


def _check_shown(paths: BoxPaths, project: str, names: list[str],
                 drifted: dict[str, list[DigestDrift]]) -> None:
    """The compare-and-set: the drift found now must be what the nightly
    push showed (the target state's `drift` lines) for these services."""
    try:
        state = read_target_state(paths, project) or {}
    except TargetStateError as e:
        raise Refused(str(e)) from e
    shown = state.get("drift") or []
    if not isinstance(shown, list) or not all(isinstance(x, str) for x in shown):
        raise Refused(f"{paths.container_update_target_state(project)}: `drift` is not a "
                      f"list of lines; remove it, and the next container-update records it "
                      f"again")
    now = sorted(f"{s}: {drift_step(s, drifted[s]).detail}" for s in names)
    reported = sorted(line for line in shown if line.split(": ", 1)[0] in names)
    if now != reported:
        raise Refused(
            f"the digest drift of {project} is not what container-update reported, so "
            f"nothing is accepted. Reported: {'; '.join(reported) or 'none'}. Now: "
            f"{'; '.join(now)}. `{cmd_hint(f'container-update {project}')}` reports it again; "
            f"accept after checking that")


def _running_digest(paths: BoxPaths, project: str, ledger: Ledger, service: str,
                    drifts: list[DigestDrift],
                    containers: dict[str, ProjectContainer], target: UpdateTarget) -> str:
    images = {d.running_image_id for d in drifts}
    if len(images) != 1:
        raise Refused(f"{project}/{service}'s drifted containers run different images ("
                      + "; ".join(f"{d.container} runs {d.running_image_id}" for d in drifts)
                      + f"), so there is no one digest to accept: run "
                      f"`{restore_command(paths, target)}`")
    entry = ledger.services[service]
    container = containers[drifts[0].container]
    try:
        digest = registry_identified(entry.repository, container.repo_digests, probe=_probe)
    except (Unconfirmed, ValueError, DockerError) as e:
        raise Refused(f"cannot tell the registry digest {project}/{service} runs: {e}") from e
    if digest is None:
        raise Refused(f"{project}/{service} runs {container.image_id}, which has no registry "
                      f"digest for {entry.repository} (built or loaded on this box), so "
                      f"there is nothing to accept: run `{restore_command(paths, target)}` "
                      f"to put its approved digest back")
    return digest


def accept_drift_locked(paths: BoxPaths, project: str, service: str | None,
                        reason: str, actor: str) -> int:
    """Approve what each drifted service (or `service`) runs now."""
    now = _now()
    try:
        target = _target(paths, project, "accept-drift")
        _quarantined(paths, project, "accept-drift", quarantine_ok=False)
        ledger = read_ledger(paths, project)
        drifted, containers = _drifted(paths, project, ledger)
        names = _chosen(project, service, drifted)
        _check_shown(paths, project, names, drifted)
        digests = {s: _running_digest(paths, project, ledger, s, drifted[s], containers,
                                      target) for s in names}
        _record(paths, project, "accept_drift", ledger, digests, reason, actor, now)
    except (Refused, StateError) as e:
        return error(str(e))
    except ValueError as e:
        return error(f"cannot accept the digest drift of {project}: {e}")
    result = apply_digests(paths, target, digests, how="accept_drift")
    log_operation(COMPONENT, f"Accept-drift {project}: {result['status']}", paths,
                  project=project, detail={"digests": digests, "actor": actor,
                                           "reason": reason.strip(),
                                           "result": result.get("reason")})
    if result["status"] != "succeeded":
        return error(f"accepting {', '.join(f'{s} {d}' for s, d in sorted(digests.items()))} "
                     f"for {project} failed: {result.get('reason')}")
    for svc in names:
        which = ", ".join(d.container for d in drifted[svc])
        print(f"Accepted {project}/{svc}: {which} runs {digests[svc]} "
              f"({drifted[svc][0].running_image_id}), now its approved digest.")
    return 0

