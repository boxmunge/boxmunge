# SPDX-License-Identifier: Apache-2.0
"""Trusting a publisher's signing identity, and taking that trust back.

A trust says: images under `match_prefix` that carry a keyless signature
from this issuer and subject are the publisher's own, so a new digest the
publisher signed need not wait out the cooldown (gate: `how=verified`).

trust_project_locked (supply-chain trust <project>) first verifies the
digest of every service of the project whose repository the identity
covers: its approved digest, or the newest digest seen when it is not yet
identified. It refuses when the identity covers none of the project's
images, when any verification fails (cosign's own words shown), and when
the identity is not one exact signer (exact_identity). Only then does it
record the decision, with the attestation of what was checked, and its
notice for the operator's nightly push (trust_notices) in the same
decision transaction; after that is saved it marks each approved digest it
verified (the tier shows `verified`). An agent may make it; the job worker
holds the project lock.

trust_host and untrust_host are the host-wide forms, the operator's only
(supervisor_only actions, run inline as root). trust_host verifies every
approved image on the box the identity covers and refuses when there is
none. They take no project lock around the decision: the host's decision
lock (`paths.supply_chain_govern(None)`) covers the decision, then each
target's ledger is updated under its project lock (waited for), Caddy's
under its ledger lock only.

untrust_locked and untrust_host remove the decision and clear every
verification of their scope (source project, or host) that rested on it,
saying which approved digests it had let past the cooldown (they keep
running; their next change waits out the cooldown). A project untrust
writes its notice too, and refuses a host trust's id, naming the
operator's `untrust --host`. An untrust whose decision is already gone
still clears verifications that name it, so running it again finishes
one that stopped part-way.

Lock order: project, then the decision lock, then the ledger lock.
"""
from __future__ import annotations

import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge.fileutil import LockError, project_lock_wait
from boxmunge.log import log_operation
from boxmunge.state import StateError
from boxmunge.supply_chain import trust_notices
from boxmunge.supply_chain.decide import Refused, error
from boxmunge.supply_chain.decisions import Decision, read_decisions, update_decisions
from boxmunge.supply_chain.exact_identity import exact_identity_problem
from boxmunge.supply_chain.ledger import (
    Entry, Ledger, Verification, VerifiedBy, read_ledger, update_ledger,
)
from boxmunge.supply_chain.publishers import baseline, same_signer
from boxmunge.supply_chain.refs import base_label
from boxmunge.supply_chain.signatures import CADDY, verify_identity
from boxmunge.supply_chain.verify import GITHUB_ACTIONS_ISSUER, Identity, VerifyError
from boxmunge.ulid import generate_ulid

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "supply-chain"
LEDGER_LOCK_WAIT_SECONDS = 600


@dataclass(frozen=True)
class Checked:
    """One image the trust verified."""

    target: str
    service: str
    repository: str
    digest: str
    approved: bool       # the digest is the service's approved one


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _scope(project: str | None) -> str:
    return project or "the host"


def _untrust_command(project: str | None, decision_id: str) -> str:
    if project is None:
        return f"sudo boxmunge-server supply-chain untrust --host {decision_id}"
    return f"boxmunge supply-chain untrust {project} {decision_id}"


def _same(a: Identity, b: Identity) -> bool:
    return same_signer(a, b) and a.match_prefix == b.match_prefix


def _refuse_baseline(identity: Identity) -> None:
    for p in baseline():
        if _same(p.identity, identity):
            raise Refused(f"{p.name} is in the shipped baseline with this identity; every "
                           f"project trusts it already")


def _refuse_known(decisions: Iterable[Decision], project: str | None,
                  identity: Identity) -> None:
    """Refuse an identity this scope already trusts (run under its decision lock)."""
    for d in decisions:
        if d.kind == "trust" and d.identity is not None and _same(d.identity, identity):
            raise Refused(f"{_scope(project)} trusts this identity already as {d.name} "
                           f"(decision {d.id}); `{_untrust_command(project, d.id)}` removes it")


def _wanted(target: str, ledger: Ledger, identity: Identity, *,
            approved_only: bool) -> list[Checked]:
    """Each service of `ledger` the identity covers, with the digest to verify."""
    found = []
    for service, entry in sorted(ledger.services.items()):
        if not identity.covers(entry.repository):
            continue
        if entry.approved is not None:
            found.append(Checked(target, service, entry.repository, entry.approved.digest, True))
        elif not approved_only and entry.seen:
            newest = max(entry.seen, key=lambda s: s.first_seen)
            found.append(Checked(target, service, entry.repository, newest.digest, False))
        elif not approved_only:
            raise Refused(f"{target}/{service} ({entry.repository}) has no digest recorded "
                           f"yet, so there is nothing to verify; its next deploy or "
                           f"container-update records one")
    return found


def _verify(name: str, identity: Identity, wanted: Iterable[Checked]) -> list[Checked]:
    """Verify each image, printing what passed; Refused at the first failure."""
    done = []
    for c in wanted:
        try:
            verify_identity(identity, c.repository, c.digest)
        except VerifyError as e:
            raise Refused(f"{c.target}/{c.service}: {c.repository}@{c.digest} did not verify "
                           f"as signed by {name}, so nothing is trusted: {e}") from e
        print(f"Verified {c.target}/{c.service}: {c.repository}@{c.digest} is signed by "
              f"{name}.")
        done.append(c)
    return done


def _marked(ledger: Ledger, checked: Iterable[Checked], decision: Decision,
            source: VerifiedBy, now: datetime) -> Ledger:
    """`ledger` with each verified approved digest marked as verified by the
    decision (when it is still the approved digest)."""
    assert decision.name is not None
    services = dict(ledger.services)
    for c in checked:
        entry = services.get(c.service)
        if c.approved and entry is not None and entry.approved is not None \
                and entry.approved.digest == c.digest:
            services[c.service] = replace(entry, verified=Verification(
                c.digest, decision.name, now, source, decision.id))
    return replace(ledger, services=services)


def _cleared(ledger: Ledger, decision_id: str, source: VerifiedBy,
             rested: list[str]) -> Ledger:
    """`ledger` without the verifications from `source` that name
    `decision_id`, on its services and its build services' bases alike;
    `rested` gets a line for each."""
    services = dict(ledger.services)
    for service, entry in sorted(ledger.services.items()):
        if _rests_on(entry, decision_id, source):
            services[service] = replace(entry, verified=None)
            rested.append(_rested_line(f"{ledger.target}/{service}", entry, "approved"))
    bases = {service: dict(refs) for service, refs in ledger.bases.items()}
    for service, refs in sorted(ledger.bases.items()):
        for ref, entry in sorted(refs.items()):
            if _rests_on(entry, decision_id, source):
                bases[service][ref] = replace(entry, verified=None)
                rested.append(_rested_line(f"{ledger.target}/{service} {base_label(ref)}", entry,
                                           "built"))
    return replace(ledger, services=services, bases=bases)


def _rests_on(entry: Entry, decision_id: str, source: VerifiedBy) -> bool:
    v = entry.verified
    return v is not None and v.decision_id == decision_id and v.source == source


def _marks(ledger: Ledger, decision_id: str, source: VerifiedBy) -> bool:
    """Whether a service or a base of `ledger` is verified by the trust."""
    entries = (*ledger.services.values(),
               *(e for refs in ledger.bases.values() for e in refs.values()))
    return any(_rests_on(e, decision_id, source) for e in entries)


def _rested_line(what: str, entry: Entry, past: str) -> str:
    a, v = entry.approved, entry.verified
    assert v is not None
    if a is not None and a.how == "verified" and a.digest == v.digest:
        return (f"{what} runs {a.digest}, {past} past the cooldown because "
                f"{v.publisher} signed it: it keeps running, and its next digest waits out "
                f"the cooldown")
    return f"{what}: no longer shown as verified by {v.publisher}"


def _trust_decision(project: str | None, name: str, identity: Identity, reason: str,
                    attestation: str | None, actor: str, now: datetime) -> Decision:
    return Decision(id=generate_ulid(), kind="trust", project=project, service=None,
                    repository=None, digest=None, identity=identity, reason=reason.strip(),
                    attestation=None if attestation is None else attestation.strip(),
                    actor=actor, created_at=now, name=name.strip())


def _report_trust(paths: BoxPaths, decision: Decision, checked: list[Checked]) -> None:
    project, identity = decision.project, decision.identity
    assert identity is not None
    detail = {"id": decision.id, "name": decision.name, "issuer": identity.issuer,
              "subject_regexp": identity.subject_regexp, "match_prefix": identity.match_prefix,
              "source_repository": identity.source_repository,
              "reason": decision.reason, "attestation": decision.attestation,
              "actor": decision.actor,
              "verified": [f"{c.target}/{c.service} {c.digest}" for c in checked]}
    log_operation(COMPONENT, f"Trusted publisher {decision.name} for {_scope(project)}",
                  paths, project=project, detail=detail)
    source = ("" if identity.source_repository is None
              else f", from the GitHub repository {identity.source_repository}")
    print(f"Trusted publisher {decision.name} ({identity.issuer}, {identity.subject_regexp}"
          f"{source}) for {_scope(project)}, for images under {identity.match_prefix}: decision "
          f"{decision.id}. A new digest it signs skips the cooldown.")
    print(f"Undo: {_untrust_command(project, decision.id)}")


def trust_project_locked(paths: BoxPaths, project: str, name: str, identity: Identity,
                         reason: str, attestation: str, actor: str) -> int:
    """Trust `identity` as publisher `name` for `project`, after verifying
    its images. The caller holds the project lock. The decision and its
    notice (trust_notices) are written in one decision transaction, the
    notice first: if saving the decisions then fails, the operator is told
    of a trust that was not made, which over-reports (the safe way) and
    never the reverse. The approved digests it verified are marked after
    the decisions are saved."""
    now = _now()
    try:
        problem = exact_identity_problem(identity)
        if problem is not None:
            raise Refused(problem)
        decision = _trust_decision(project, name, identity, reason, attestation, actor, now)
        _refuse_baseline(identity)
        _refuse_known(read_decisions(paths, project), project, identity)
        ledger = read_ledger(paths, project)
        wanted = _wanted(project, ledger, identity, approved_only=False)
        if not wanted:
            repos = sorted({e.repository for e in ledger.services.values()})
            raise Refused(f"the identity matches none of {project}'s images (match_prefix "
                           f"{identity.match_prefix}; its images: {', '.join(repos) or 'none'})")
        checked = _verify(decision.name or name, identity, wanted)

        def add(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            _refuse_known(decisions, project, identity)
            trust_notices.append(paths, project, trust_notices.notice(
                "trust", decision, actor, now))
            return (*decisions, decision)
        update_decisions(paths, project, add)
        update_ledger(paths, project,
                      lambda current: _marked(current, checked, decision, "project", now))
    except (Refused, StateError) as e:
        return error(str(e))
    except ValueError as e:
        return error(f"cannot trust {name!r} for {project}: {e}")
    _report_trust(paths, decision, checked)
    return 0


def _untrust_report(paths: BoxPaths, project: str | None, decision_id: str,
                    removed: Decision | None, rested: list[str], actor: str) -> None:
    who = removed.name if removed is not None else "an already removed trust"
    log_operation(COMPONENT, f"Untrusted {who} for {_scope(project)}", paths,
                  project=project, detail={"id": decision_id, "actor": actor,
                                           "cleared": rested})
    print(f"Untrusted {who} for {_scope(project)} (decision {decision_id}).")
    for line in rested:
        print(line + ".")
    if not rested:
        print("No approved digest rested on it.")


def _no_trust(paths: BoxPaths, project: str | None, decision_id: str) -> Refused:
    trusts = [f"{d.id} {d.name} ({d.identity.match_prefix})"
              for d in read_decisions(paths, project)
              if d.kind == "trust" and d.identity is not None]
    return Refused(f"{_scope(project)} has no trust {decision_id}; its trusts: "
                   f"{'; '.join(trusts) or 'none'}")


def _host_trust_refusal(paths: BoxPaths, project: str, decision_id: str) -> Refused | None:
    """The refusal for a project untrust given a host trust's id, or None."""
    host = any(d.id == decision_id for d in read_decisions(paths, None))
    if not (host or _marks(read_ledger(paths, project), decision_id, "host")):
        return None
    return Refused(f"{decision_id} is a host-wide trust: it applies to every project, and "
                   f"untrusting it here would change nothing. The operator removes it with "
                   f"`{_untrust_command(None, decision_id)}`")


def untrust_locked(paths: BoxPaths, project: str, decision_id: str, actor: str) -> int:
    """Remove trust `decision_id` of `project` and the project verifications
    that rested on it, with its notice in the same decision transaction.
    The caller holds the project lock."""
    removed: list[Decision] = []
    rested: list[str] = []

    def remove(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
        removed[:] = [d for d in decisions if d.id == decision_id and d.kind == "trust"]
        rested.clear()
        if not removed:
            host = _host_trust_refusal(paths, project, decision_id)
            if host is not None:
                raise host
        update_ledger(paths, project,
                      lambda current: _cleared(current, decision_id, "project", rested))
        if not removed and not rested:
            raise _no_trust(paths, project, decision_id)
        for d in removed:
            trust_notices.append(paths, project, trust_notices.notice(
                "untrust", d, actor, _now()))
        return tuple(d for d in decisions if d not in removed)
    try:
        update_decisions(paths, project, remove)
    except (Refused, StateError) as e:
        return error(str(e))
    _untrust_report(paths, project, decision_id, removed[0] if removed else None, rested, actor)
    return 0


# --- host-wide: the operator's, inline as the supervisor account ----------

def _targets(paths: BoxPaths) -> list[str]:
    """Every target with a ledger: Caddy, then the projects, by name."""
    folder = paths.supply_chain_ledger(CADDY).parent
    if not folder.is_dir():
        return []
    names = sorted(p.stem for p in folder.glob("*.json") if not p.name.startswith("."))
    return sorted(names, key=lambda n: (n != CADDY, n))


@contextmanager
def _target_locked(paths: BoxPaths, target: str) -> Iterator[None]:
    """A project's lock (waited for, with a note); Caddy has none here."""
    if target == CADDY:
        yield
        return

    def waiting(holder: str | None) -> None:
        print(f"waiting for {target}'s lock (held by {holder or 'another operation'})...",
              flush=True)
    with project_lock_wait(target, paths, timeout=LEDGER_LOCK_WAIT_SECONDS, on_wait=waiting):
        yield


def trust_host(paths: BoxPaths, name: str, identity: Identity, reason: str,
               actor: str) -> int:
    """Trust `identity` as publisher `name` for every project and Caddy,
    after verifying every approved image on the box it covers."""
    now = _now()
    if identity.issuer == GITHUB_ACTIONS_ISSUER and identity.source_repository is None:
        print(f"WARNING: this trust names no --source-repository. At {GITHUB_ACTIONS_ISSUER} "
              f"the subject is a workflow file, and a reusable workflow's is the same for "
              f"every repository that calls it, so any of them could sign as this publisher. "
              f"Name the publisher's repository unless that is what you mean.",
              file=sys.stderr)
    try:
        decision = _trust_decision(None, name, identity, reason, None, actor, now)
        _refuse_baseline(identity)
        _refuse_known(read_decisions(paths, None), None, identity)
        wanted = [c for t in _targets(paths)
                  for c in _wanted(t, read_ledger(paths, t), identity, approved_only=True)]
        if not wanted:
            raise Refused(f"the identity matches no approved image on this box (match_prefix "
                           f"{identity.match_prefix})")
        checked = _verify(decision.name or name, identity, wanted)

        def add(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
            _refuse_known(decisions, None, identity)
            return (*decisions, decision)
        update_decisions(paths, None, add)
    except (Refused, StateError) as e:
        return error(str(e))
    except ValueError as e:
        return error(f"cannot trust {name!r} for the host: {e}")
    _report_trust(paths, decision, checked)
    unmarked = []
    for target in sorted({c.target for c in checked}):
        mine = [c for c in checked if c.target == target]
        try:
            with _target_locked(paths, target):
                update_ledger(paths, target,
                              lambda current: _marked(current, mine, decision, "host", now))
        except (LockError, StateError) as e:
            unmarked.append(f"{target}: {e}")
    if unmarked:
        return error(f"the trust {decision.id} is recorded and in force, but these approved "
                     f"digests are not marked verified, so their tier does not show it until "
                     f"this publisher's next signed digest is approved: {'; '.join(unmarked)}")
    return 0


def untrust_host(paths: BoxPaths, decision_id: str, actor: str) -> int:
    """Remove host trust `decision_id`, then clear the verifications that
    rested on it in every target's ledger."""
    removed: list[Decision] = []

    def remove(decisions: tuple[Decision, ...]) -> tuple[Decision, ...]:
        removed[:] = [d for d in decisions if d.id == decision_id and d.kind == "trust"]
        return tuple(d for d in decisions if d not in removed)
    rested: list[str] = []
    try:
        update_decisions(paths, None, remove)
    except StateError as e:
        return error(str(e))
    try:
        for target in _targets(paths):
            if not _marks(read_ledger(paths, target), decision_id, "host"):
                continue
            with _target_locked(paths, target):
                update_ledger(paths, target,
                              lambda current: _cleared(current, decision_id, "host", rested))
    except (LockError, StateError) as e:
        return error(f"the trust is removed, but a ledger still marks digests verified by "
                     f"it ({e}): run `{_untrust_command(None, decision_id)}` again; it "
                     f"clears what is left")
    if not removed and not rested:
        return error(str(_no_trust(paths, None, decision_id)))
    _untrust_report(paths, None, decision_id, removed[0] if removed else None, rested, actor)
    return 0
