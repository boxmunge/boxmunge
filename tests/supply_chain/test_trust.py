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
                    r"@refs/tags/[^/@]+$", "ghcr.io/example/", "example/app")
ATTESTATION = ("Searched the web for the example.org publisher: nothing negative. Identity "
               "from https://example.org/docs/signing and its release.yml.")


def _entry(repository: str = APP, *, approved: str | None = D_OLD,
           seen: tuple[Seen, ...] = ()) -> Entry:
    t0 = NOW - timedelta(days=5)
    return Entry(ref=repository.rsplit("/", 1)[-1] + ":1", repository=repository,
                 approved=Approval(approved, "deploy", t0) if approved else None,
                 image_id=IMAGE, seen=(Seen(D_OLD, t0, t0), *seen), last_failed=None,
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
    return derive(service, entry, build=False, patched=False, hours=24, held=None,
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
    _ledger(paths, web=_entry(approved=None, seen=(Seen(D_NEW, NOW - timedelta(hours=1), NOW - timedelta(hours=1)),)))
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


def test_core_refuses_a_pattern_identity_whoever_calls_it(paths, cosign, capsys) -> None:
    calls, _ = cosign
    _ledger(paths, web=_entry())
    wide = Identity(IDENTITY.issuer, r"^https://github\.com/.+$", IDENTITY.match_prefix,
                    IDENTITY.source_repository)
    assert _trust(paths, identity=wide) == 1
    assert "names one exact identity" in capsys.readouterr().err
    assert calls == [] and read_decisions(paths, "myapp") == ()


def test_trust_then_untrust_before_the_night_tells_both(paths, cosign) -> None:
    from boxmunge.supply_chain import trust_notices
    _ledger(paths, web=_entry())
    assert _trust(paths) == 0
    (decision,) = read_decisions(paths, "myapp")
    assert trust.untrust_locked(paths, "myapp", decision.id, "agent:mcp(claude)") == 0
    told = trust_notices.pending(paths)
    assert [(n.event, n.decision_id) for n in told] == [
        ("trust", decision.id), ("untrust", decision.id)]
    assert told[0].line().startswith("agent:mcp(claude) trusted publisher Example (")
    assert told[0].line().endswith(f"Undo: boxmunge supply-chain untrust myapp {decision.id}")
    assert told[1].line().startswith("agent:mcp(claude) untrusted publisher Example (")
    trust_notices.mark_sent(paths, told)
    assert trust_notices.pending(paths) == ()


def test_project_untrust_of_a_host_trust_is_refused(paths, cosign, capsys) -> None:
    _ledger(paths, "myapp", web=_entry())
    assert trust.trust_host(paths, "Example", IDENTITY, "everywhere", "operator:supervisor") == 0
    (decision,) = read_decisions(paths, None)
    capsys.readouterr()
    assert trust.untrust_locked(paths, "myapp", decision.id, "agent:mcp(claude)") == 1
    err = capsys.readouterr().err
    assert "is a host-wide trust" in err
    assert f"sudo boxmunge-server supply-chain untrust --host {decision.id}" in err
    assert read_decisions(paths, None) == (decision,)
    assert read_ledger(paths, "myapp").services["web"].verified.decision_id == decision.id


def test_untrust_host_clears_every_target_and_a_rerun_finishes_it(paths, cosign, capsys,
                                                                  monkeypatch) -> None:
    from contextlib import contextmanager

    from boxmunge.fileutil import LockError
    _ledger(paths, "myapp", web=_entry())
    _ledger(paths, "demo", api=_entry("ghcr.io/example/api"))
    assert trust.trust_host(paths, "Example", IDENTITY, "everywhere", "operator:supervisor") == 0
    (decision,) = read_decisions(paths, None)
    real = trust._target_locked

    @contextmanager
    def busy(paths, target):
        if target == "myapp":
            raise LockError("'myapp' stayed locked for 600s, held by a deploy.")
        with real(paths, target):
            yield
    monkeypatch.setattr(trust, "_target_locked", busy)
    capsys.readouterr()
    assert trust.untrust_host(paths, decision.id, "operator:supervisor") == 1
    err = capsys.readouterr().err
    assert "the trust is removed, but a ledger still marks digests" in err
    assert f"untrust --host {decision.id}` again" in err
    assert read_decisions(paths, None) == ()
    monkeypatch.setattr(trust, "_target_locked", real)
    assert trust.untrust_host(paths, decision.id, "operator:supervisor") == 0
    assert _tier(paths, "web") is Tier.COOLDOWN and _tier(paths, "api", "demo") is Tier.COOLDOWN
    assert trust.untrust_host(paths, decision.id, "operator:supervisor") == 1
    assert "the host has no trust" in capsys.readouterr().err


def test_targets_are_caddy_then_projects_by_name(paths) -> None:
    for target in ("zeta", "caddy", "alpha"):
        _ledger(paths, target, web=_entry())
    assert trust._targets(paths) == ["caddy", "alpha", "zeta"]


def test_host_trust_that_cannot_mark_a_ledger_exits_1(paths, cosign, capsys,
                                                      monkeypatch) -> None:
    from contextlib import contextmanager

    from boxmunge.fileutil import LockError
    _ledger(paths, "myapp", web=_entry())

    @contextmanager
    def busy(paths, target):
        raise LockError("held")
        yield
    monkeypatch.setattr(trust, "_target_locked", busy)
    assert trust.trust_host(paths, "Example", IDENTITY, "x", "operator:supervisor") == 1
    assert "is recorded and in force" in capsys.readouterr().err
    assert len(read_decisions(paths, None)) == 1


def _base_verified_by(paths, target: str, decision_id: str, source: str) -> None:
    """A tracked base of build service `app` the gate applied past the
    cooldown because the trust's publisher signed it (gate.plan_bases)."""
    def applied(ledger: Ledger) -> Ledger:
        base = Entry(ref="ghcr.io/example/base:1", repository="ghcr.io/example/base",
                     approved=Approval(D_NEW, "verified", NOW), image_id=None,
                     seen=(Seen(D_NEW, NOW, NOW),), last_failed=None,
                     verified=Verification(D_NEW, "Example", NOW, source, decision_id))
        return replace(ledger, bases={"app": {base.ref: base}})
    update_ledger(paths, target, applied)


def _base_tier(paths, target: str) -> Tier:
    ledger = read_ledger(paths, target)
    return derive("app", None, build=True, patched=False, hours=24, held=None,
                  updates_enabled=True, drift=False, now=NOW,
                  bases=ledger.bases["app"]).base_tiers["ghcr.io/example/base:1"]


def test_untrust_clears_a_base_verification_and_says_so(paths, cosign, capsys) -> None:
    """SUPPLY-03: a base built past the cooldown on the trust is cleared and listed."""
    _ledger(paths, web=_entry())
    assert _trust(paths) == 0
    (decision,) = read_decisions(paths, "myapp")
    _base_verified_by(paths, "myapp", decision.id, "project")
    # Only the base rests on it: the service's mark went with a newer approval.
    update_ledger(paths, "myapp", lambda l: replace(
        l, services={"web": replace(l.services["web"], verified=None)}))
    assert _base_tier(paths, "myapp") is Tier.VERIFIED
    capsys.readouterr()
    assert trust.untrust_locked(paths, "myapp", decision.id, "operator:ssh") == 0
    base = read_ledger(paths, "myapp").bases["app"]["ghcr.io/example/base:1"]
    assert base.verified is None and _base_tier(paths, "myapp") is Tier.COOLDOWN
    out = capsys.readouterr().out
    assert (f"myapp/app FROM ghcr.io/example/base:1 runs {D_NEW}, built past the cooldown "
            f"because Example signed it") in out
    assert "No approved digest rested on it." not in out


def test_untrust_host_clears_a_target_where_only_a_base_names_it(paths, cosign,
                                                                capsys) -> None:
    _ledger(paths, "myapp", web=_entry())
    assert trust.trust_host(paths, "Example", IDENTITY, "everywhere", "operator:supervisor") == 0
    (decision,) = read_decisions(paths, None)
    _ledger(paths, "demo", db=_entry("docker.io/library/postgres"))
    _base_verified_by(paths, "demo", decision.id, "host")
    capsys.readouterr()
    assert trust.untrust_host(paths, decision.id, "operator:supervisor") == 0
    assert read_ledger(paths, "demo").bases["app"]["ghcr.io/example/base:1"].verified is None
    assert _base_tier(paths, "demo") is Tier.COOLDOWN
    assert "demo/app FROM ghcr.io/example/base:1 runs" in capsys.readouterr().out


def test_project_untrust_refuses_a_host_id_only_a_base_names(paths, cosign, capsys) -> None:
    _ledger(paths, "myapp", web=_entry())
    _base_verified_by(paths, "myapp", "01JDQ8V7Z3K4M5N6P7Q8R9S0TV", "host")
    assert trust.untrust_locked(paths, "myapp", "01JDQ8V7Z3K4M5N6P7Q8R9S0TV",
                                "agent:mcp(claude)") == 1
    assert "is a host-wide trust" in capsys.readouterr().err


def test_project_trust_at_github_needs_the_source_repository(paths, cosign, capsys) -> None:
    """SUPPLY-02: a reusable workflow's subject is shared by every caller."""
    calls, _ = cosign
    _ledger(paths, web=_entry())
    shared = Identity(IDENTITY.issuer, r"^https://github\.com/slsa-framework/slsa-github-"
                      r"generator/\.github/workflows/generator_container_slsa3\.yml"
                      r"@refs/tags/[^/@]+$", IDENTITY.match_prefix)
    assert _trust(paths, identity=shared) == 1
    assert "source_repository" in capsys.readouterr().err
    assert calls == [] and read_decisions(paths, "myapp") == ()
    pinned = replace(shared, source_repository="example/app")
    assert _trust(paths, identity=pinned) == 0
    (decision,) = read_decisions(paths, "myapp")
    assert decision.identity.source_repository == "example/app"
    from boxmunge.supply_chain import trust_notices
    (told,) = trust_notices.pending(paths)
    assert "repository example/app)" in told.line()


def test_host_trust_at_github_may_omit_the_source_repository(paths, cosign) -> None:
    _ledger(paths, "myapp", web=_entry())
    loose = replace(IDENTITY, source_repository=None)
    assert trust.trust_host(paths, "Example", loose, "everywhere", "operator:supervisor") == 0
    (decision,) = read_decisions(paths, None)
    assert decision.identity.source_repository is None


def test_host_trust_at_github_without_source_repository_warns(paths, cosign, capsys) -> None:
    _ledger(paths, "myapp", web=_entry())
    loose = replace(IDENTITY, source_repository=None)
    assert trust.trust_host(paths, "Example", loose, "everywhere", "operator:supervisor") == 0
    assert "WARNING: this trust names no --source-repository" in capsys.readouterr().err


def test_a_project_trust_problem_names_its_own_fields() -> None:
    """Plugin install words exact-signer problems in its flags; a project
    trust's stay in its own field names."""
    from boxmunge.supply_chain.exact_identity import exact_identity_problem
    from boxmunge.supply_chain.verify import GITHUB_ACTIONS_ISSUER
    assert exact_identity_problem(Identity("https://issuer.example.com/?q=1", "^ci@example\\.com$", "ghcr.io/o/")
                                  ).startswith("a project trust's issuer is one literal https URL")
    assert exact_identity_problem(Identity("https://issuer.example.com", "^ci.*$", "ghcr.io/o/")
                                  ).startswith("a project trust's subject_regexp names one exact identity")
    problem = exact_identity_problem(Identity(GITHUB_ACTIONS_ISSUER, "^ci@example\\.com$", "ghcr.io/o/"))
    assert problem.startswith(f"a project trust at {GITHUB_ACTIONS_ISSUER} names the GitHub repository "
                              "whose workflow signs (source_repository, owner/name)")
