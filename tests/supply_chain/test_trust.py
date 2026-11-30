# SPDX-License-Identifier: Apache-2.0
"""Trusting a publisher and taking it back (supply_chain.trust): verify
first, record, mark the approved digests verified, and undo all of it."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import boxmunge.supply_chain.signatures as signatures
import boxmunge.supply_chain.trust as trust
from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, Seen, Verification, approve, read_ledger, update_ledger,
)
from boxmunge.supply_chain.tiers import Tier, derive
from boxmunge.supply_chain.verify import Identity, VerifyError

NOW = datetime(2026, 12, 3, 2, 10, tzinfo=timezone.utc)
D_OLD, D_NEW = ("sha256:" + c * 64 for c in "ab")
IMAGE = "sha256:" + "f" * 64
APP = "ghcr.io/example/app"
IDENTITY = Identity("https://token.actions.githubusercontent.com",
                    r"^https://github\.com/example/app/\.github/workflows/release\.yml"
                    r"@refs/tags/v.+$", "ghcr.io/example/")
ATTESTATION = ("Searched the web for the example.org publisher: nothing negative. Identity "
               "from https://example.org/docs/signing and its release.yml.")


def _entry(repository: str = APP, *, approved: str | None = D_OLD,
           seen: tuple[Seen, ...] = ()) -> Entry:
    t0 = NOW - timedelta(days=5)
    return Entry(ref=repository.rsplit("/", 1)[-1] + ":1", repository=repository,
                 approved=Approval(approved, "deploy", t0) if approved else None,
                 image_id=IMAGE, seen=(Seen(D_OLD, t0), *seen), last_failed=None,
                 verified=None)


def _ledger(paths, target: str = "myapp", **services: Entry) -> None:
    update_ledger(paths, target, lambda _: Ledger(target, services, {}))


@pytest.fixture
def cosign(monkeypatch):
    """verify_image as the trust calls it: {ref: VerifyError or None}; every
    call recorded."""
    calls: list[str] = []
    fails: dict[str, str] = {}

    def verify(repository, digest, identity, *, docker_config):
        ref = f"{repository}@{digest}"
        calls.append(ref)
        if ref in fails:
            raise VerifyError(fails[ref])
    monkeypatch.setattr(signatures, "verify_image", verify)
    monkeypatch.setattr(trust, "_now", lambda: NOW)
    return calls, fails


def _trust(paths, project: str = "myapp", identity: Identity = IDENTITY) -> int:
    return trust.trust_project_locked(paths, project, "Example", identity, "our own images",
                                      ATTESTATION, "agent:mcp(claude)")


def _tier(paths, service: str = "web", target: str = "myapp") -> Tier:
    entry = read_ledger(paths, target).services[service]
    return derive(service, entry, build=False, patched=False, hours=24, held=False,
                  updates_enabled=True, drift=False, now=NOW, bases={}).tier


def test_trust_verifies_records_and_marks_the_approved_digest(paths, cosign, capsys) -> None:
    calls, _ = cosign
    _ledger(paths, web=_entry(), db=_entry("docker.io/library/postgres"))
    assert _tier(paths) is Tier.COOLDOWN
    assert _trust(paths) == 0
    assert calls == [f"{APP}@{D_OLD}"]       # postgres is not under the prefix
    (decision,) = read_decisions(paths, "myapp")
    assert (decision.kind, decision.name, decision.identity, decision.attestation,
            decision.actor) == ("trust", "Example", IDENTITY, ATTESTATION, "agent:mcp(claude)")
    assert read_ledger(paths, "myapp").services["web"].verified == Verification(
        D_OLD, "Example", NOW, "project", decision.id)
    assert _tier(paths) is Tier.VERIFIED and _tier(paths, "db") is Tier.COOLDOWN
    out = capsys.readouterr().out
    assert f"Undo: boxmunge supply-chain untrust myapp {decision.id}" in out


def test_trust_verifies_the_newest_seen_digest_of_a_service_not_yet_identified(
        paths, cosign) -> None:
    calls, _ = cosign
    _ledger(paths, web=_entry(approved=None, seen=(Seen(D_NEW, NOW - timedelta(hours=1)),)))
    assert _trust(paths) == 0
    assert calls == [f"{APP}@{D_NEW}"]
    assert read_ledger(paths, "myapp").services["web"].verified is None   # nothing approved


def test_trust_refused_when_verification_fails(paths, cosign, capsys) -> None:
    _, fails = cosign
    fails[f"{APP}@{D_OLD}"] = ("cosign verify ghcr.io/example/app@... failed (exit 12): "
                               "Error: no matching signatures")
    _ledger(paths, web=_entry())
    assert _trust(paths) == 1
    err = capsys.readouterr().err
    assert err.startswith("ERROR: myapp/web: ") and "no matching signatures" in err
    assert "nothing is trusted" in err
    assert read_decisions(paths, "myapp") == ()
    assert read_ledger(paths, "myapp").services["web"].verified is None


def test_trust_refused_when_identity_matches_nothing(paths, cosign, capsys) -> None:
    calls, _ = cosign
    _ledger(paths, db=_entry("docker.io/library/postgres"))
    assert _trust(paths) == 1
    err = capsys.readouterr().err
    assert "the identity matches none of myapp's images" in err
    assert "docker.io/library/postgres" in err
    assert calls == [] and read_decisions(paths, "myapp") == ()


def test_trust_refuses_the_same_identity_twice(paths, cosign, capsys) -> None:
    _ledger(paths, web=_entry())
    assert _trust(paths) == 0
    capsys.readouterr()
    assert _trust(paths) == 1
    assert "trusts this identity already" in capsys.readouterr().err
    assert len(read_decisions(paths, "myapp")) == 1


def test_untrust_restores_cooldown_tier(paths, cosign, capsys) -> None:
    _ledger(paths, web=_entry())
    assert _trust(paths) == 0
    (decision,) = read_decisions(paths, "myapp")
    # The gate later applied a new digest because this publisher signed it.
    def applied(ledger: Ledger) -> Ledger:
        web = approve(ledger.services["web"], D_NEW, "verified", NOW, IMAGE)
        web = replace(web, verified=Verification(D_NEW, "Example", NOW, "project", decision.id))
        return replace(ledger, services={"web": web})
    update_ledger(paths, "myapp", applied)
    assert _tier(paths) is Tier.VERIFIED
    capsys.readouterr()
    assert trust.untrust_locked(paths, "myapp", decision.id, "operator:ssh") == 0
    assert read_decisions(paths, "myapp") == ()
    assert read_ledger(paths, "myapp").services["web"].verified is None
    assert _tier(paths) is Tier.COOLDOWN
    out = capsys.readouterr().out
    assert f"myapp/web runs {D_NEW}, approved past the cooldown because Example signed it" \
        in out
    # Again: nothing left, and it says which trusts there are.
    assert trust.untrust_locked(paths, "myapp", decision.id, "operator:ssh") == 1
    assert f"myapp has no trust {decision.id}; its trusts: none" in capsys.readouterr().err


def test_host_trust_verifies_every_covered_approved_image(paths, cosign, capsys) -> None:
    calls, _ = cosign
    _ledger(paths, "myapp", web=_entry())
    _ledger(paths, "demo", api=_entry("ghcr.io/example/api"),
            db=_entry("docker.io/library/postgres"))
    assert trust.trust_host(paths, "Example", IDENTITY, "everywhere", "operator:supervisor") == 0
    assert sorted(calls) == [f"ghcr.io/example/api@{D_OLD}", f"{APP}@{D_OLD}"]
    (decision,) = read_decisions(paths, None)
    assert decision.project is None and decision.attestation is None
    for target, service in (("myapp", "web"), ("demo", "api")):
        verified = read_ledger(paths, target).services[service].verified
        assert (verified.source, verified.decision_id) == ("host", decision.id)
    assert "sudo boxmunge-server supply-chain untrust --host" in capsys.readouterr().out
    assert trust.untrust_host(paths, decision.id, "operator:supervisor") == 0
    assert read_decisions(paths, None) == ()
    assert _tier(paths, "api", "demo") is Tier.COOLDOWN


def test_host_trust_refused_when_no_approved_image_matches(paths, cosign, capsys) -> None:
    _ledger(paths, "myapp", web=_entry(approved=None))
    assert trust.trust_host(paths, "Example", IDENTITY, "x", "operator:supervisor") == 1
    assert "matches no approved image on this box" in capsys.readouterr().err
    assert read_decisions(paths, None) == ()
