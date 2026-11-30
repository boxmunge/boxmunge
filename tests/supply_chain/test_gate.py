# SPDX-License-Identifier: Apache-2.0
"""The container-update gate's plan: probe, identify, cooldown, per service."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.drift import DigestDrift
from boxmunge.supply_chain.gate import (
    PullError, Running, StepKind, blocking, no_publishers_trusted, plan_target, pull_by_digest,
    to_apply,
)
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen
from boxmunge.supply_chain.registry_probe import ProbeError

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)
D1, D2, D3 = ("sha256:" + c * 64 for c in "123")
OLD_ID, NEW_ID = ("sha256:" + c * 64 for c in "ab")
REPO = "docker.io/library/postgres"


def _entry(approved=D1, seen=((D1, T0 - 10 * DAY),), last_failed=None, how="deploy") -> Entry:
    return Entry(ref="postgres:16", repository=REPO,
                 approved=Approval(approved, how, T0 - 10 * DAY) if approved else None,
                 image_id=OLD_ID, seen=tuple(Seen(d, t) for d, t in seen),
                 last_failed=last_failed, verified=None)


def _ledger(**services: Entry) -> Ledger:
    return Ledger("myapp", services, {})


def _plan(ledger, *, now=T0, hours=24, probed=D2, held=frozenset(), pull=None,
          running=None, drift=(), verified=no_publishers_trusted):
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
    assert ledger.services["db"].seen[-1] == Seen(D2, T0)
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
    assert ledger.services["db"] == _entry()


def test_verified_digest_applies_without_soaking() -> None:
    _, steps = _plan(_ledger(db=_entry()), verified=lambda svc, d: (svc, d) == ("db", D2))
    assert (steps[0].kind, steps[0].how) == (StepKind.APPLY, "verified")


def test_no_publishers_trusted_until_verification_arrives() -> None:
    assert no_publishers_trusted("db", D2) is False
    assert "Task 20" in (no_publishers_trusted.__doc__ or "")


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
    assert entry.approved is None and entry.seen == (Seen(D2, T0),)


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
                               held=lambda s: None, verified=no_publishers_trusted,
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
    for verified in (no_publishers_trusted, lambda svc, d: True):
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
                            verified=no_publishers_trusted, probe=lambda ref: D1, pull=None,
                            local=local)
    assert asked == [f"{REPO}@{D1}"]
    assert ledger.services["db"].image_id == recorded
    assert ledger.services["db"].approved == seeded.approved


def test_an_entry_with_its_image_id_asks_the_store_nothing() -> None:
    def local(ref):
        raise AssertionError(ref)
    plan_target(_ledger(db=_entry()), {"db": Running("postgres:16", OLD_ID)}, now=T0,
                hours=24, held=lambda s: None, verified=no_publishers_trusted,
                probe=lambda ref: D1, pull=None, local=local)


def test_a_held_service_not_yet_identified_does_not_point_at_approve() -> None:
    """approve cannot move a service with no approved digest, so its
    PENDING detail names what identifies it instead."""
    _, (step,) = _plan(_ledger(db=_entry(approved=None, seen=())), hours=0, held={"db"})
    assert (step.kind, step.held) == (StepKind.PENDING, "pinned")
    assert "not yet identified" in step.detail and "approve cannot move it" in step.detail
    assert "prod-deploy myapp --redeploy" in step.detail
    assert "waits for supply-chain approve" not in step.detail
