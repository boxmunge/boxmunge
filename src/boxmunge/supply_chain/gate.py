# SPDX-License-Identifier: Apache-2.0
"""The container-update gate: which digest each registry service moves to.

container-update plans each target (plan_target) before it pulls anything.
Per service, in order:

1. Digest drift (supply_chain.drift): a service running an image the box
   did not approve is DRIFT, and the whole target applies nothing.
2. A digest the user wrote in compose.yml (`how=compose`) is NOT_PROBED:
   only the user moves it.
3. The registry probe of the service's tag (registry_probe, no pull). Any
   failure is PROBE_FAILED, and the target records and applies nothing:
   there is no pull-to-find-out.
4. A service not yet identified (no approved digest) is identified by
   pulling `<repository>@<probed>` and comparing image IDs with the
   running container: the same image is IDENTIFIED (approved,
   `how=grandfather`); another is only seen, and waits like any new digest.
5. The probed digest is observed (its first-seen time is the cooldown's
   clock). When it is a candidate (newer than the approved digest) and the
   cooldown is on, its publisher signature is checked (`verified`, a
   signatures.SignatureCheck); the Verification is recorded on the entry
   only when the digest is APPLY `how=verified`. Then the service is APPLY
   when the cooldown is off (`hours == 0`, the newest digest seen), the
   digest verified tonight (`how=verified`), or a digest has soaked and
   the tag still named it at the end of its cooldown
   (cooldown.newest_soaked); else SOAKING until its clears_at, or
   UNCHANGED. A digest the tag moved on from before its cooldown ended is
   never applied, and the step's warning says so
   (cooldown.moved_on_text). A held service (supply_chain.stance: pinned, or the manual
   update stance) gets PENDING instead of APPLY, verified or not. A failed
   signature check is not a refusal: the digest soaks like any other, and
   its step carries "signature check failed: <first line>" (Step.warning),
   which the nightly notice shows.

plan_bases applies rules 3 and 5 to each build service's tracked `FROM`
bases (ledger `bases`), the signature check included: what moves there is
rebuilt into the installed release (supply_chain.rebuild).

An approved service whose ledger records no image ID (Caddy as install's
seed leaves it: the release floor, `how=floor`) is identified on its first
run: when its container runs the approved digest's local image, that image
ID is recorded. Nothing is pulled for it.

Every pull is `docker pull <repository>@<digest>` (pull_by_digest): no tag
ever moves. A dry run plans with `pull=None` and pulls nothing.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum

from boxmunge import docker_containers, docker_run
from boxmunge.docker_run import DockerError
from boxmunge.paths import BoxPaths
from boxmunge.printable_text import first_line, one_line
from boxmunge.supply_chain.cooldown import (
    clears_at, is_candidate, moved_on, moved_on_text, newest_soaked, soaking, withdrawn,
    withdrawn_text,
)
from boxmunge.supply_chain.drift import DigestDrift
from boxmunge.supply_chain.image_ids import log_refresh
from boxmunge.supply_chain.ledger import (
    Entry, How, Ledger, Verification, approve, observe, tracked_base,
)
from boxmunge.supply_chain.refs import base_image, parse_image_ref
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest
from boxmunge.supply_chain.timestamps import to_z
from boxmunge.supply_chain.verify import VerifyError

# A publisher-signature check (supply_chain.signatures.signature_check):
# the Verification of a digest of the entry's repository, None when no
# trusted publisher covers it; raises VerifyError when the check failed.
SignatureCheck = Callable[[Entry, str], "Verification | None"]

PULL_TIMEOUT_SECONDS = 600
_STDERR_KEPT = 500
_MESSAGE_KEPT = 800


class StepKind(Enum):
    UNCHANGED = "unchanged"
    SOAKING = "soaking"
    APPLY = "apply"
    PENDING = "pending"
    DRIFT = "drift"
    PROBE_FAILED = "probe_failed"
    IDENTIFIED = "identified"
    NOT_PROBED = "not_probed"


@dataclass(frozen=True)
class Step:
    """What the gate decided for one service tonight, or (`base` set) for
    one `FROM` base of a build service (plan_bases). `held` is why a
    PENDING step waits for an approval (stance.Held.why)."""

    service: str
    kind: StepKind
    digest: str | None
    how: How | None
    clears_at: datetime | None
    detail: str
    held: str | None = None
    base: str | None = None
    # "signature check failed: <first line>" when tonight's check failed.
    warning: str | None = None
    # A held PENDING service with no approved digest yet: approve cannot move it.
    unidentified: bool = False


@dataclass(frozen=True)
class Running:
    """A service as it runs: the image its deployed model names, and the
    image ID its containers run."""

    ref: str
    image_id: str


class PullError(Exception):
    """`docker pull <repository>@<digest>` did not leave that image here.
    Its text is one printable line: it relays the registry's own words
    (printable_text)."""

    def __init__(self, message: str) -> None:
        super().__init__(one_line(message, _MESSAGE_KEPT))


def pull_by_digest(ref: str) -> str:
    """Pull `ref` (`<repository>@sha256:<digest>`, nothing else) and return
    the local image ID it names. Raises ValueError for any other reference
    (nothing is run), PullError when the pull fails or leaves no image."""
    name = parse_image_ref(ref)
    if name.digest is None or name.tag is not None or ref != name.by_digest(name.digest):
        raise ValueError(f"{ref!r} is not <repository>@sha256:<digest>; a pull by tag "
                         f"would move the tag")
    try:
        result = docker_run.run(["docker", "pull", ref], capture=True, check=False,
                                timeout=PULL_TIMEOUT_SECONDS)
    except (DockerError, OSError) as e:
        raise PullError(f"docker pull {ref} failed: {e}") from e
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()[:_STDERR_KEPT]
        raise PullError(f"docker pull {ref} failed (exit {result.returncode}): "
                        f"{stderr or '(no stderr output)'}")
    try:
        image = docker_containers.local_image(ref)
    except DockerError as e:
        raise PullError(f"after docker pull {ref}: {e}") from e
    if image is None:
        raise PullError(f"docker pull {ref} succeeded but the local image store has no "
                        f"such image")
    return image.image_id


def _local_image_id(ref: str) -> str | None:
    image = docker_containers.local_image(ref)
    return None if image is None else image.image_id


def plan_target(
    ledger: Ledger, running: Mapping[str, Running], *, now: datetime, hours: int,
    held: Callable[[str], str | None], verified: SignatureCheck,
    probe: Callable[[str], str] = probe_digest,
    pull: Callable[[str], str] | None = pull_by_digest,
    drift: Iterable[DigestDrift] = (),
    local: Callable[[str], str | None] = _local_image_id,
    paths: BoxPaths | None = None,
) -> tuple[Ledger, tuple[Step, ...]]:
    """The ledger with tonight's observations and identifications recorded,
    and one Step per running service, by service. When a probe fails the
    ledger is returned unchanged and nothing is pulled. `held` names why
    a service is held (stance.Held.why), None when it is not. `pull` is
    None for a dry run: a service not yet identified is then only
    observed. `local`
    names the local image ID of a `<repository>@<digest>` (None: not
    here); by default the local image store is asked. Raises PullError
    when an identifying pull fails, DockerError when the local image store
    cannot be asked. `paths` enables operational logging of image ID refreshes."""
    drifted: dict[str, list[DigestDrift]] = {}
    for d in drift:
        drifted.setdefault(d.service, []).append(d)
    steps: dict[str, Step] = {}
    entries: dict[str, Entry] = {}
    probed: dict[str, str] = {}
    for service in sorted(running):
        entry = _entry(ledger.services.get(service), running[service])
        if service in drifted:
            steps[service] = drift_step(service, drifted[service])
        elif entry is None or (entry.approved is not None and entry.approved.how == "compose"):
            digest = entry.approved.digest if entry and entry.approved else \
                parse_image_ref(running[service].ref).digest
            steps[service] = Step(service, StepKind.NOT_PROBED, digest, "compose", None,
                                  "compose.yml names the digest; only a deploy moves it")
        else:
            entries[service] = entry
            try:
                probed[service] = probe(entry.ref)
            except (ProbeError, ValueError) as e:
                steps[service] = Step(service, StepKind.PROBE_FAILED, None, None, None,
                                      one_line(str(e), _MESSAGE_KEPT))
    if any(s.kind is StepKind.PROBE_FAILED for s in steps.values()):
        for service in probed:
            steps[service] = Step(service, StepKind.UNCHANGED, None, None, None,
                                  "not judged: a probe of this target failed, so it changes "
                                  "nothing tonight")
        return ledger, tuple(steps[s] for s in sorted(steps))
    for service, step in steps.items():
        if step.kind is StepKind.NOT_PROBED and service in ledger.services:
            entries[service] = _image_known(ledger.services[service], running[service], local,
                                            paths, ledger.target, service)
    for service, digest in probed.items():
        entry = entries[service] = _image_known(entries[service], running[service], local,
                                               paths, ledger.target, service)
        if entry.approved is None and pull is not None:
            image_id = pull(parse_image_ref(entry.repository).by_digest(digest))
            if image_id == running[service].image_id:
                entries[service] = approve(observe(entry, digest, now), digest,
                                           "grandfather", now, image_id)
                steps[service] = Step(service, StepKind.IDENTIFIED, digest, "grandfather",
                                      None, f"runs {entry.ref} at {digest}")
                continue
        entries[service], steps[service] = _checked_judge(
            ledger.target, service, observe(entry, digest, now), digest, now=now,
            hours=hours, held=held, check=verified)
    out = replace(ledger, services={**ledger.services, **entries})
    return out, tuple(steps[s] for s in sorted(steps))


def plan_bases(
    ledger: Ledger, *, now: datetime, hours: int, held: Callable[[str], str | None],
    verified: SignatureCheck, probe: Callable[[str], str] = probe_digest,
) -> tuple[Ledger, tuple[Step, ...]]:
    """The ledger with tonight's sightings of each tracked base
    (tracked_base) recorded, and one Step per tracked base (`base` set), by
    service and ref, judged as plan_target judges a service: APPLY once a
    digest soaked (or its publisher signature verified tonight, or the
    cooldown is off), PENDING for a held build service (pinned, or the
    manual stance), SOAKING, UNCHANGED. Each ref is probed once. When a probe fails the ledger is returned unchanged: every base
    of the target is PROBE_FAILED or not judged. A base never tracked (an
    ARG with no value, a remote context) is not probed and never moves."""
    tracked = {(service, ref): entry for service, refs in sorted(ledger.bases.items())
               for ref, entry in sorted(refs.items()) if tracked_base(ledger, service, ref)}
    probed: dict[str, str] = {}
    failed: dict[str, str] = {}
    for ref in sorted({ref for _, ref in tracked}):
        try:
            probed[ref] = probe(base_image(ref))
        except (ProbeError, ValueError) as e:
            failed[ref] = one_line(str(e), _MESSAGE_KEPT)
    if failed:
        return ledger, tuple(
            Step(service, StepKind.PROBE_FAILED, None, None, None, failed[ref], base=ref)
            if ref in failed else
            Step(service, StepKind.UNCHANGED, None, None, None, "not judged: a probe of "
                 "this target failed, so it changes nothing tonight", base=ref)
            for service, ref in tracked)
    bases = {service: dict(refs) for service, refs in ledger.bases.items()}
    steps: list[Step] = []
    for (service, ref), entry in tracked.items():
        bases[service][ref], step = _checked_judge(
            ledger.target, service, observe(entry, probed[ref], now), probed[ref], now=now,
            hours=hours, held=held, check=verified)
        steps.append(replace(step, base=ref))
    return replace(ledger, bases=bases), tuple(steps)


def _checked_judge(target: str, service: str, entry: Entry, digest: str, *,
                   now: datetime, hours: int, held: Callable[[str], str | None],
                   check: SignatureCheck) -> tuple[Entry, Step]:
    """Check `digest`'s publisher signature (verify_candidate), then judge it
    (_judge): the entry, with the Verification recorded only when the step
    applies it `how=verified` (a held service is PENDING, verified or not,
    and keeps its approved digest's verification), and the step, carrying a
    failed check's warning."""
    signed, warning = verify_candidate(entry, digest, hours=hours, check=check)
    step = _judge(target, service, entry, digest, now=now, hours=hours, held=held,
                  verified=lambda d: signed is not None and signed.digest == d)
    step = replace(step, warning="; ".join(w for w in (warning, step.warning) if w) or None)
    if step.kind is StepKind.APPLY and step.how == "verified":
        entry = replace(entry, verified=signed)
    return entry, step


def _image_known(entry: Entry, run: Running, local: Callable[[str], str | None],
                 paths: BoxPaths | None, target: str, service: str) -> Entry:
    """`entry` with the image ID it runs recorded, when it is approved with
    a missing or stale ID and the container runs the approved digest's
    local image. Both IDs being compared here come from the current store."""
    if entry.approved is None or entry.image_id == run.image_id:
        return entry
    ref = parse_image_ref(entry.repository).by_digest(entry.approved.digest)
    if local(ref) != run.image_id:
        return entry
    if paths is not None:
        log_refresh(paths, target, service, entry.approved.digest, entry.image_id, run.image_id)
    return replace(entry, image_id=run.image_id)


def _entry(existing: Entry | None, run: Running) -> Entry | None:
    """The ledger entry the gate judges, or None when compose.yml names a
    digest. A service not yet identified whose compose tag changed starts
    a fresh entry for the new tag."""
    name = parse_image_ref(run.ref)
    if existing is not None:
        if existing.approved is None and name.digest is None and run.ref != existing.ref:
            return _fresh(run, name.repository)
        return existing
    if name.digest is not None:
        return None
    return _fresh(run, name.repository)


def _fresh(run: Running, repository: str) -> Entry:
    return Entry(ref=run.ref, repository=repository, approved=None, image_id=run.image_id,
                 seen=(), last_failed=None, verified=None)


def verify_candidate(entry: Entry, probed: str, *, hours: int, check: SignatureCheck,
                     ) -> tuple[Verification | None, str | None]:
    """Check the publisher signature of `probed` (already observed in
    `entry`) when it is a candidate and the cooldown is on. Returns the
    Verification (None: no publisher covers it, or not checked) and the
    warning to show when the check failed. The caller records the
    Verification on the entry only for the digest it applies, so a held or
    failed candidate never replaces the approved digest's."""
    if hours == 0 or not is_candidate(entry, probed):
        return None, None
    try:
        return check(entry, probed), None
    except VerifyError as e:
        return None, f"signature check failed: {first_line(str(e))}"


def pick_digest(entry: Entry, probed: str, *, now: datetime, hours: int,
                verified: Callable[[str], bool]) -> tuple[str, How, str] | None:
    """The digest an unheld service moves to, why it may (`how`) and a
    note; None when none may. `probed` is the digest its tag names now,
    already observed in `entry`. The gate and `supply-chain approve` (a
    held service's pending digest) both judge by this, under either stance;
    `verified` says whether a digest passed tonight's signature check
    (verify_candidate)."""
    if is_candidate(entry, probed):
        if hours == 0:
            return probed, "cooldown", "the cooldown is off (cooldown_hours: 0)"
        if verified(probed):
            return probed, "verified", "its publisher's signature verified"
    done = newest_soaked(entry, now, hours)
    if done is not None and done.digest == probed:   # not one the tag has left
        return done.digest, "cooldown", f"first seen {to_z(done.first_seen)}, soaked {hours}h"
    return None


def _judge(target: str, service: str, entry: Entry, digest: str, *, now: datetime,
           hours: int, held: Callable[[str], str | None],
           verified: Callable[[str], bool]) -> Step:
    step = _judged(target, service, entry, digest, now=now, hours=hours, held=held,
                   verified=verified)
    if (gone := withdrawn(entry, now, hours, digest)) is not None:
        step = replace(step, warning=withdrawn_text(gone))
    stale = moved_on(entry, now, hours, digest)
    if stale is None:
        return step
    if step.kind is StepKind.APPLY:   # an older digest stayed published and applies
        return replace(step, detail=f"{step.detail}; {stale.digest} is skipped: the tag "
                                    f"moved on before it finished its cooldown")
    return replace(step, warning=moved_on_text(stale))


def _judged(target: str, service: str, entry: Entry, digest: str, *, now: datetime,
            hours: int, held: Callable[[str], str | None],
            verified: Callable[[str], bool]) -> Step:
    approved = entry.approved.digest if entry.approved else None
    note = "" if entry.approved else "not yet identified: "
    if digest == approved:
        return Step(service, StepKind.UNCHANGED, digest, None, None,
                    f"{entry.ref} still names the approved digest")
    pick = pick_digest(entry, digest, now=now, hours=hours, verified=verified)
    if pick is not None:
        if (why := held(service)) is not None:
            if entry.approved is None:
                return Step(service, StepKind.PENDING, pick[0], None, None,
                            f"{target}/{service} is held ({why}) and not yet identified, "
                            f"so approve cannot move it to {pick[0]}: the next "
                            f"container-update identifies it when it runs the image its "
                            f"tag names, else `boxmunge prod-deploy {target} --redeploy` "
                            f"records what it runs", held=why,
                            unidentified=True)
            return Step(service, StepKind.PENDING, pick[0], None, None,
                        f"{target}/{service} is held ({why}); {pick[0]} waits for "
                        f"supply-chain approve", held=why)
        return Step(service, StepKind.APPLY, pick[0], pick[1], None, note + pick[2])
    if (waiting := soaking(entry, now, hours) if hours else None) is not None:
        clears = clears_at(waiting, hours)
        return Step(service, StepKind.SOAKING, waiting.digest, None, clears,
                    f"{note}first seen {to_z(waiting.first_seen)}; the {hours}h cooldown "
                    f"clears {to_z(clears)}")
    why = "it, or a digest after it, failed to apply before" if entry.last_failed else \
        "it is not newer than the approved digest"
    return Step(service, StepKind.UNCHANGED, digest, None, None,
                f"{note}{entry.ref} names {digest}, not applied: {why}")


def drift_step(service: str, drifts: list[DigestDrift]) -> Step:
    """The DRIFT step of `service` (its drifted containers). Its detail is
    the line the drift push shows and the target state records."""
    d = drifts[0]
    store = d.approved_image_id or "not in the local image store"
    text = "; ".join(f"container {x.container} runs {x.running_image_id}" for x in drifts)
    return Step(service, StepKind.DRIFT, d.approved_digest, None, None,
                f"{text}, not its approved digest {d.approved_digest} ({store})")


def blocking(steps: Iterable[Step]) -> str | None:
    """Why the target applies nothing tonight (`probe_failed: ...`, then
    `digest_drift: ...` when both), or None."""
    steps = tuple(steps)
    found = []
    for kind, label in ((StepKind.PROBE_FAILED, "probe_failed"),
                        (StepKind.DRIFT, "digest_drift")):
        hit = [s for s in steps if s.kind is kind]
        if hit:
            found.append(f"{label}: " + "; ".join(f"{s.service}: {s.detail}" for s in hit))
    return "; ".join(found) or None


def to_apply(steps: Iterable[Step]) -> dict[str, tuple[str, How]]:
    """{service: (digest, how)} the target applies tonight; {} when blocked."""
    steps = tuple(steps)
    if blocking(steps) is not None:
        return {}
    out: dict[str, tuple[str, How]] = {}
    for s in steps:
        if s.kind is StepKind.APPLY:
            assert s.digest is not None and s.how is not None
            out[s.service] = (s.digest, s.how)
    return out
