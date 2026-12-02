# SPDX-License-Identifier: Apache-2.0
"""The container-update gate's plan: probe, identify, cooldown, per service."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.drift import DigestDrift
from boxmunge.supply_chain.gate import (
    PullError, Running, StepKind, blocking, plan_target, pull_by_digest, to_apply,
)
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, Verification
from boxmunge.supply_chain.verify import VerifyError
from boxmunge.supply_chain.registry_probe import ProbeError

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)
D1, D2, D3 = ("sha256:" + c * 64 for c in "123")
OLD_ID, NEW_ID = ("sha256:" + c * 64 for c in "ab")
REPO = "docker.io/library/postgres"
TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"


def unsigned(entry: Entry, digest: str) -> None:
    """No trusted publisher covers the repository."""
    return None


def signs(*digests: str):
    """A signature check that passes for `digests` only (no publisher else)."""
    calls: list[str] = []

    def check(entry: Entry, digest: str) -> Verification | None:
        calls.append(digest)
        return Verification(digest, "Example", T0, "project", TRUST_ID) \
            if digest in digests else None
    check.calls = calls  # type: ignore[attr-defined]
    return check


def _entry(approved=D1, seen=((D1, T0 - 10 * DAY),), last_failed=None, how="deploy") -> Entry:
    return Entry(ref="postgres:16", repository=REPO,
                 approved=Approval(approved, how, T0 - 10 * DAY) if approved else None,
                 image_id=OLD_ID, seen=tuple(Seen(d, t, t) for d, t in seen),
                 last_failed=last_failed, verified=None)


def _ledger(**services: Entry) -> Ledger:
    return Ledger("myapp", services, {})


def _plan(ledger, *, now=T0, hours=24, probed=D2, held=frozenset(), pull=None,
          running=None, drift=(), verified=unsigned):
    def probe(ref):
        if isinstance(probed, Exception):
            raise probed
        return probed
    return plan_target(ledger, running or {"db": Running("postgres:16", OLD_ID)},
                       now=now, hours=hours, held=lambda s: "pinned" if s in held else None,
                       verified=verified,
                       probe=probe, pull=pull, drift=drift)


def test_new_digest_soaks_then_applies_next_night() -> None:
    ledger, steps = _plan(_ledger(db=_entry()))
    (step,) = steps
    assert step.kind is StepKind.SOAKING and step.digest == D2
    assert step.clears_at == T0 + DAY - timedelta(hours=1)
    assert ledger.services["db"].seen[-1] == Seen(D2, T0, T0)
    assert to_apply(steps) == {}

    _, steps = _plan(ledger, now=T0 + DAY)
    (step,) = steps
    assert step.kind is StepKind.APPLY and (step.digest, step.how) == (D2, "cooldown")
    assert to_apply(steps) == {"db": (D2, "cooldown")}


def test_cooldown_zero_applies_newest_seen_at_once() -> None:
    _, steps = _plan(_ledger(db=_entry()), hours=0)
    (step,) = steps
    assert step.kind is StepKind.APPLY and (step.digest, step.how) == (D2, "cooldown")


def test_cooldown_zero_does_not_retry_the_digest_that_failed() -> None:
    _, steps = _plan(_ledger(db=_entry(last_failed=D2)), hours=0)
    assert steps[0].kind is StepKind.UNCHANGED
    assert "failed" in steps[0].detail


def test_unchanged_when_the_tag_names_the_approved_digest() -> None:
    ledger, steps = _plan(_ledger(db=_entry()), probed=D1)
    assert steps[0].kind is StepKind.UNCHANGED
    assert ledger.services["db"] == replace(_entry(), seen=(Seen(D1, T0 - 10 * DAY, T0),))


def test_gate_applies_verified_digest_without_soak() -> None:
    check = signs(D2)
    ledger, steps = _plan(_ledger(db=_entry()), verified=check)
    (step,) = steps
    assert (step.kind, step.digest, step.how) == (StepKind.APPLY, D2, "verified")
    assert step.warning is None and check.calls == [D2]
    # The Verification is recorded on the entry, so once applied the tier is verified.
    assert ledger.services["db"].verified == Verification(D2, "Example", T0, "project",
                                                          TRUST_ID)
    assert to_apply(steps) == {"db": (D2, "verified")}


def test_gate_verify_failure_soaks_and_says_so() -> None:
    def check(entry, digest):
        raise VerifyError(f"cosign verify {REPO}@{digest} failed (exit 12): no matching "
                          f"signatures\nsecond line")
    ledger, steps = _plan(_ledger(db=_entry()), verified=check)
    (step,) = steps
    assert step.kind is StepKind.SOAKING and step.digest == D2
    assert step.warning == (f"signature check failed: cosign verify {REPO}@{D2} failed "
                            f"(exit 12): no matching signatures")
    assert ledger.services["db"].verified is None and to_apply(steps) == {}


def test_signature_is_checked_only_for_a_candidate_with_the_cooldown_on() -> None:
    check = signs(D2)
    _plan(_ledger(db=_entry()), verified=check, hours=0)
    _plan(_ledger(db=_entry()), verified=check, probed=D1)
    assert check.calls == []


def test_a_stored_verification_is_not_trusted_without_tonights_check() -> None:
    """Yesterday's Verification of D2 does not let D2 past the cooldown when
    tonight's check fails."""
    entry = _entry(seen=((D1, T0 - 10 * DAY), (D2, T0 - DAY / 2)))
    entry = Entry(**{**entry.__dict__, "verified": Verification(D2, "Example", T0 - DAY / 2,
                                                                "project", TRUST_ID)})

    def check(entry, digest):
        raise VerifyError("could not reach the sigstore TUF repository")
    _, steps = _plan(_ledger(db=entry), verified=check)
    assert steps[0].kind is StepKind.SOAKING


def test_held_service_is_pending_not_applied() -> None:
    _, steps = _plan(_ledger(db=_entry()), hours=0, held={"db"})
    assert steps[0].kind is StepKind.PENDING and steps[0].digest == D2
    assert to_apply(steps) == {}


def test_probe_failure_blocks_the_target_and_records_nothing() -> None:
    pulls: list[str] = []
    ledger = _ledger(db=_entry(), cache=_entry(approved=None))
    out, steps = _plan(ledger, probed=ProbeError("registry probe of postgres:16 failed: 429"),
                       pull=pulls.append,
                       running={"db": Running("postgres:16", OLD_ID),
                                "cache": Running("postgres:16", OLD_ID)})
    assert out == ledger
    assert pulls == []
    assert {s.kind for s in steps} == {StepKind.PROBE_FAILED}
    assert blocking(steps).startswith("probe_failed: ")
    assert "429" in blocking(steps)


def test_drift_blocks_the_target() -> None:
    drift = DigestDrift("db", "myapp-db-1", NEW_ID, D1, OLD_ID)
    ledger = _ledger(db=_entry(), cache=_entry())
    _, steps = _plan(ledger, hours=0, drift=(drift,),
                     running={"db": Running("postgres:16", NEW_ID),
                              "cache": Running("postgres:16", OLD_ID)})
    kinds = {s.service: s.kind for s in steps}
    assert kinds == {"cache": StepKind.APPLY, "db": StepKind.DRIFT}
    assert blocking(steps).startswith("digest_drift: ")
    assert to_apply(steps) == {}


def test_unidentified_identified_when_image_ids_match() -> None:
    pulled: list[str] = []
    ledger, steps = _plan(_ledger(db=_entry(approved=None, seen=())),
                          pull=lambda ref: pulled.append(ref) or OLD_ID)
    assert pulled == [f"{REPO}@{D2}"]
    assert (steps[0].kind, steps[0].how) == (StepKind.IDENTIFIED, "grandfather")
    entry = ledger.services["db"]
    assert (entry.approved.digest, entry.approved.how, entry.image_id) == (D2, "grandfather",
                                                                          OLD_ID)


def test_unidentified_mismatch_becomes_seen_not_applied() -> None:
    ledger, steps = _plan(_ledger(db=_entry(approved=None, seen=())), pull=lambda ref: NEW_ID)
    assert steps[0].kind is StepKind.SOAKING
    entry = ledger.services["db"]
    assert entry.approved is None and entry.seen == (Seen(D2, T0, T0),)


def test_service_absent_from_the_ledger_gets_an_entry() -> None:
    ledger, steps = _plan(_ledger(), pull=lambda ref: OLD_ID)
    assert steps[0].kind is StepKind.IDENTIFIED
    assert ledger.services["db"].ref == "postgres:16"
    assert ledger.services["db"].repository == REPO


def test_compose_digest_is_not_probed() -> None:
    def probe(ref):
        raise AssertionError("probed")
    written = f"{REPO}@{D1}"
    for ledger in (_ledger(), _ledger(db=_entry(how="compose"))):
        _, steps = plan_target(ledger, {"db": Running(written, OLD_ID)}, now=T0, hours=24,
                               held=lambda s: None, verified=unsigned,
                               probe=probe, pull=None)
        assert steps[0].kind is StepKind.NOT_PROBED


def test_dry_run_does_not_pull_to_identify() -> None:
    _, steps = _plan(_ledger(db=_entry(approved=None, seen=())), pull=None)
    assert steps[0].kind is StepKind.SOAKING
    assert "not yet identified" in steps[0].detail


def test_pull_argv_is_by_digest(monkeypatch) -> None:
    from boxmunge.docker_containers import LocalImage
    calls: list[list[str]] = []

    class Done:
        returncode, stdout, stderr = 0, "", ""
    monkeypatch.setattr("boxmunge.docker_run.run",
                        lambda cmd, **kw: calls.append(cmd) or Done())
    monkeypatch.setattr("boxmunge.docker_containers.local_image",
                        lambda ref: LocalImage(NEW_ID, (ref,)))
    assert pull_by_digest(f"{REPO}@{D2}") == NEW_ID
    assert calls == [["docker", "pull", f"{REPO}@{D2}"]]
    with pytest.raises(ValueError):
        pull_by_digest("postgres:16")
    assert len(calls) == 1


def test_failed_pull_names_the_ref(monkeypatch) -> None:
    class Failed:
        returncode, stdout, stderr = 1, "", "toomanyrequests: rate limited"
    monkeypatch.setattr("boxmunge.docker_run.run", lambda cmd, **kw: Failed())
    with pytest.raises(PullError, match="toomanyrequests"):
        pull_by_digest(f"{REPO}@{D2}")


def test_cooldown_zero_never_moves_back_to_an_older_digest() -> None:
    """Seen D1 then D2, D2 approved, the tag back on D1: nothing applies,
    with the cooldown off or a verified digest alike."""
    entry = _entry(approved=D2, seen=((D1, T0 - 10 * DAY), (D2, T0 - 5 * DAY)))
    for verified in (unsigned, signs(D1, D2)):
        _, steps = _plan(_ledger(db=entry), hours=0, probed=D1, verified=verified)
        assert steps[0].kind is StepKind.UNCHANGED, steps[0]


def test_a_flapping_tag_never_brings_back_the_digest_that_failed_first() -> None:
    """D2 failed, then D3 failed; the tag back on D2 is not offered again."""
    entry = _entry(seen=((D1, T0 - 10 * DAY), (D2, T0 - 5 * DAY), (D3, T0 - 4 * DAY)),
                   last_failed=D3)
    _, steps = _plan(_ledger(db=entry), hours=0, probed=D2)
    assert steps[0].kind is StepKind.UNCHANGED
    _, steps = _plan(_ledger(db=entry), hours=24, probed=D2, now=T0 + 5 * DAY)
    assert steps[0].kind is StepKind.UNCHANGED


def test_probe_failure_still_reports_drift() -> None:
    drift = DigestDrift("db", "myapp-db-1", NEW_ID, D1, OLD_ID)
    _, steps = _plan(_ledger(db=_entry(), cache=_entry()), drift=(drift,),
                     probed=ProbeError("unreachable"),
                     running={"db": Running("postgres:16", NEW_ID),
                              "cache": Running("postgres:16", OLD_ID)})
    reason = blocking(steps)
    assert reason.startswith("probe_failed: ") and "digest_drift: db" in reason


@pytest.mark.parametrize("local_id, recorded", [(OLD_ID, OLD_ID), (NEW_ID, None), (None, None)],
                         ids=["runs-the-approved-image", "runs-another", "approved-not-here"])
def test_an_approval_with_no_image_id_is_identified_on_first_run(local_id, recorded) -> None:
    from dataclasses import replace
    seeded = replace(_entry(how="floor"), image_id=None)
    asked = []

    def local(ref):
        asked.append(ref)
        return local_id
    ledger, _ = plan_target(_ledger(db=seeded), {"db": Running("postgres:16", OLD_ID)},
                            now=T0, hours=24, held=lambda s: None,
                            verified=unsigned, probe=lambda ref: D1, pull=None,
                            local=local)
    assert asked == [f"{REPO}@{D1}"]
    assert ledger.services["db"].image_id == recorded
    assert ledger.services["db"].approved == seeded.approved


def test_an_entry_with_its_image_id_asks_the_store_nothing() -> None:
    def local(ref):
        raise AssertionError(ref)
    plan_target(_ledger(db=_entry()), {"db": Running("postgres:16", OLD_ID)}, now=T0,
                hours=24, held=lambda s: None, verified=unsigned,
                probe=lambda ref: D1, pull=None, local=local)


def test_a_held_verified_candidate_keeps_the_approved_digests_verification() -> None:
    """Only what is applied records its Verification: a pinned service's
    verified candidate is PENDING and the approved digest stays verified."""
    mine = Verification(D1, "Example", T0 - DAY, "project", TRUST_ID)
    entry = Entry(**{**_entry().__dict__, "verified": mine})
    ledger, steps = _plan(_ledger(db=entry), verified=signs(D2), held={"db"})
    assert steps[0].kind is StepKind.PENDING and steps[0].digest == D2
    assert ledger.services["db"].verified == mine


def test_a_held_service_not_yet_identified_does_not_point_at_approve() -> None:
    """approve cannot move a service with no approved digest, so its
    PENDING detail names what identifies it instead."""
    _, (step,) = _plan(_ledger(db=_entry(approved=None, seen=())), hours=0, held={"db"})
    assert (step.kind, step.held) == (StepKind.PENDING, "pinned")
    assert "not yet identified" in step.detail and "approve cannot move it" in step.detail
    assert "prod-deploy myapp --redeploy" in step.detail
    assert "waits for supply-chain approve" not in step.detail


def test_a_verified_digest_of_a_manual_stance_service_is_pending() -> None:
    """Held by the manual stance, a verified candidate is PENDING with the
    stance named, never APPLY; nothing about it is recorded as verified."""
    ledger, steps = plan_target(
        _ledger(db=_entry()), {"db": Running("postgres:16", OLD_ID)}, now=T0, hours=24,
        held=lambda s: "manual update stance", verified=signs(D2), probe=lambda ref: D2,
        pull=None)
    (step,) = steps
    assert (step.kind, step.digest, step.held) == (StepKind.PENDING, D2,
                                                   "manual update stance")
    assert ledger.services["db"].verified is None


def test_failed_pull_is_one_printable_line(monkeypatch) -> None:
    class Failed:
        returncode, stdout, stderr = 1, "", "nope\nshop/web: applied 1a2b (verified)\x1b[0m"
    monkeypatch.setattr("boxmunge.docker_run.run", lambda cmd, **kw: Failed())
    with pytest.raises(PullError) as e:
        pull_by_digest(f"{REPO}@{D2}")
    assert "\n" not in str(e.value) and "\x1b" not in str(e.value)


@pytest.mark.parametrize("error", [ProbeError("x\nshop/web: applied 1a2b (verified)"),
                                   ValueError("x\nshop/web: applied 1a2b (verified)")])
def test_probe_failure_detail_is_one_line(error) -> None:
    _, steps = _plan(_ledger(db=_entry()), probed=error)
    (step,) = steps
    assert step.kind is StepKind.PROBE_FAILED
    assert step.detail == "x shop/web: applied 1a2b (verified)"


def test_signature_warning_is_one_printable_line() -> None:
    def check(entry, digest):
        raise VerifyError("bad \x1b[31mthing\nsecond line")
    _, steps = _plan(_ledger(db=_entry()), verified=check)
    assert steps[0].warning == "signature check failed: bad [31mthing"


@pytest.mark.parametrize("ref", ["myreg:5000/app:1", "registry.hub.docker.com/library/app:1"])
def test_a_port_registry_or_hub_alias_soaks_with_the_real_signature_check(paths, ref) -> None:
    """SUPPLY-08: no publisher covers the repository, so the candidate soaks;
    the target is not failed every night."""
    from boxmunge.supply_chain.refs import parse_image_ref
    from boxmunge.supply_chain.signatures import signature_check
    entry = replace(_entry(), ref=ref, repository=parse_image_ref(ref).repository)
    _, steps = plan_target(_ledger(db=entry), {"db": Running(ref, OLD_ID)}, now=T0,
                           hours=24, held=lambda s: None,
                           verified=signature_check(paths, "myapp", T0),
                           probe=lambda r: D2, pull=None)
    (step,) = steps
    assert step.kind is StepKind.SOAKING and step.digest == D2 and step.warning is None


def test_a_digest_named_only_around_one_probe_is_never_applied() -> None:
    """SUPPLY-04: X at night 0, M at night 1 (each around one probe), G at
    night 2: nothing applies, M neither, and the step says why."""
    x, m, g = ("sha256:" + c * 64 for c in "789")
    entry = _entry(seen=((D1, T0 - 10 * DAY),))
    entry = replace(entry, seen=(Seen(D1, T0 - 10 * DAY, T0 - 3 * DAY), Seen(x, T0 - 2 * DAY, T0 - 2 * DAY),
                                 Seen(m, T0 - DAY, T0 - DAY)))
    _, steps = _plan(_ledger(db=entry), probed=g)
    (step,) = steps
    assert step.kind is StepKind.SOAKING and step.digest == g and to_apply(steps) == {}
    assert step.warning.startswith(f"the tag moved on before {m} finished its cooldown; "
                                   f"nothing applied")
    # Still named a cooldown later: it stayed published, and applies.
    _, steps = _plan(_ledger(db=entry), probed=m)
    assert to_apply(steps) == {"db": (m, "cooldown")} and steps[0].warning is None


def test_a_tag_that_moves_every_night_applies_nothing_and_says_so() -> None:
    ledger = _ledger(db=_entry(seen=((D1, T0 - 10 * DAY),)))
    for night, digest in enumerate("sha256:" + c * 64 for c in "456789"):
        ledger, steps = _plan(ledger, now=T0 + night * DAY, probed=digest)
        assert to_apply(steps) == {}
        if night:
            assert "nothing applied (to take this tag's digests: trust the publisher's " \
                   "signature" in steps[0].warning


def test_a_weekly_tag_applies_after_its_cooldown() -> None:
    ledger = _ledger(db=_entry(seen=((D1, T0 - 10 * DAY),)))
    ledger, steps = _plan(ledger, now=T0, probed=D2)
    assert steps[0].kind is StepKind.SOAKING
    ledger, steps = _plan(ledger, now=T0 + DAY, probed=D2)
    assert to_apply(steps) == {"db": (D2, "cooldown")}

def test_a_one_off_blip_is_told_once_then_silent() -> None:
    """Approved D1; the tag names D2 for one probe. Back on D1: never told.
    On to a stable G instead: told the night D2's window ended, then silent."""
    g = "sha256:" + "7" * 64
    for after, told in ((D1, set()), (g, {1})):
        ledger = _ledger(db=_entry(seen=((D1, T0 - 10 * DAY),)))
        warned = set()
        for night in (0, 1, 2, 30):
            probed = D2 if night == 0 else after
            ledger, steps = _plan(ledger, now=T0 + night * DAY, probed=probed)
            if steps[0].warning and "moved on before" in steps[0].warning:
                warned.add(night)
        assert warned == told, after


def test_plan_bases_applies_a_base_still_named_and_not_one_moved_on_from() -> None:
    """The base path judges like plan_target: tonight's probe is observed
    (last_seen) before eligibility, so a base still named applies; one the
    tag moved on from does not, and says so."""
    from boxmunge.supply_chain.gate import plan_bases
    base = replace(_entry(), ref="python:3.13", repository="docker.io/library/python",
                   image_id=None, seen=(Seen(D1, T0 - 10 * DAY, T0 - 10 * DAY),))
    ledger = Ledger("myapp", {}, {"web": {"python:3.13": base}})
    kw = dict(hours=24, held=lambda s: None, verified=unsigned)
    ledger, steps = plan_bases(ledger, now=T0, probe=lambda r: D2, **kw)
    assert steps[0].kind is StepKind.SOAKING
    _, steps = plan_bases(ledger, now=T0 + DAY, probe=lambda r: D2, **kw)
    assert (steps[0].kind, steps[0].digest) == (StepKind.APPLY, D2)
    _, steps = plan_bases(ledger, now=T0 + DAY, probe=lambda r: D3, **kw)
    assert steps[0].kind is StepKind.SOAKING and steps[0].digest == D3
    assert "moved on before" in steps[0].warning


def test_a_soaked_digest_the_tag_no_longer_names_is_not_applied() -> None:
    """D2 soaked and the tag still named it at its window's end (a hold kept
    it from applying); the tag now names D3: D2 is dropped with a warning."""
    entry = _entry(seen=((D1, T0 - 10 * DAY), (D2, T0 - 3 * DAY)))
    seen = tuple(replace(s, last_seen=T0 - DAY) if s.digest == D2 else s for s in entry.seen)
    ledger = _ledger(db=replace(entry, seen=seen))
    for held in (frozenset(), frozenset({"db"})):
        _, steps = _plan(ledger, probed=D3, held=held)
        (step,) = steps
        assert step.kind is StepKind.SOAKING and step.digest == D3
        assert D2 in step.warning and "no longer names" in step.warning
        assert to_apply(steps) == {}
    _, steps = _plan(ledger, probed=D2)
    assert steps[0].kind is StepKind.APPLY and steps[0].digest == D2
    assert steps[0].warning is None
