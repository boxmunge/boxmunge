# SPDX-License-Identifier: Apache-2.0
"""The govern decisions: skip-cooldown and accept-drift
(supply_chain.decide_govern), their actions, the deploy shell's refusal,
and the quarantine alert's cooldown notes."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

import boxmunge.commands.security_enforce as security_enforce
import boxmunge.supply_chain.decide_govern as govern
from boxmunge.api.actions import build_registry
from boxmunge.api.principal import Principal, Tier as ApiTier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.container_update_targets import write_target_state
from boxmunge.docker_containers import LocalImage
from boxmunge.lifecycle import Block, BlockReason
from boxmunge.shell import operator_only_reason
from boxmunge.supply_chain.decisions import read_decisions
from boxmunge.supply_chain.drift import DigestDrift
from boxmunge.supply_chain.gate import drift_step
from boxmunge.supply_chain.ledger import (
    Seen, Verification, approve, read_ledger, update_ledger,
)
from boxmunge.supply_chain.notes import CooldownNote, cooldown_notes
from boxmunge.supply_chain.tiers import Tier, derive
from boxmunge.supply_chain.verify import VerifyError
from tests.api.fakes import make_invoker
from tests.supply_chain.test_decide import (  # noqa: F401 - box is a fixture
    D_NEW, D_NEWER, D_OLD, IMAGE, NAME, NOW, PG, REDIS, Box, _entry, _ledger, _pinned, box,
)

PG_REPO = "docker.io/library/postgres"
RUNNING = "sha256:" + "e" * 64
SOAKING = Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2))      # clears 2026-12-04T00:10:00Z
SOAKED = Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=1))  # named through it


@pytest.fixture
def gbox(paths, request, monkeypatch) -> Box:
    """`box`, with the govern core's own seams: its clock, and an apply that
    approves in the ledger as the real one does."""
    b = request.getfixturevalue("box")
    monkeypatch.setattr(govern, "_now", lambda: NOW)

    def apply(paths, target, digests, how):
        b.applied.append((dict(digests), how))

        def approved(ledger):
            return replace(ledger, services={**ledger.services, **{
                s: approve(ledger.services[s], d, how, NOW, IMAGE) for s, d in digests.items()}})
        update_ledger(paths, NAME, approved)
        return {"status": "succeeded", "reason": None, "applied": sorted(digests)}
    monkeypatch.setattr(govern, "apply_digests", apply)
    return b


def _tier(paths, service: str = "db") -> Tier:
    entry = read_ledger(paths, NAME).services[service]
    return derive(service, entry, build=False, patched=False, hours=24, held=None,
                  updates_enabled=True, drift=False, now=NOW, bases={}).tier


# --- skip-cooldown ----------------------------------------------------------

def test_skip_cooldown_records_decision_with_digests(paths, gbox, capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)),
            cache=_entry((Seen(D_NEWER, NOW - timedelta(hours=1), NOW - timedelta(hours=1)),), ref=REDIS))
    assert govern.skip_cooldown_locked(paths, NAME, None, "fix for CVE-2026-1", "operator") == 0
    decisions = read_decisions(paths, NAME)
    assert [(d.kind, d.service, d.digest, d.actor, d.reason) for d in decisions] == [
        ("skip_cooldown", "cache", D_NEWER, "operator", "fix for CVE-2026-1"),
        ("skip_cooldown", "db", D_NEW, "operator", "fix for CVE-2026-1")]
    assert gbox.applied == [({"cache": D_NEWER, "db": D_NEW}, "skip_cooldown")]
    assert f"Applied {NAME}/db at {D_NEW}, skipping its cooldown." in capsys.readouterr().out


def test_skip_cooldown_applies_now_and_tier_untrusted(paths, gbox) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    assert _tier(paths) is Tier.COOLDOWN
    assert govern.skip_cooldown_locked(paths, NAME, "db", "fix now", "operator") == 0
    entry = read_ledger(paths, NAME).services["db"]
    assert (entry.approved.digest, entry.approved.how) == (D_NEW, "skip_cooldown")
    assert _tier(paths) is Tier.UNTRUSTED


@pytest.mark.parametrize("seen, why", [
    ((SOAKED,), "has cleared it and container-update applies it at its next run"),
    ((), "the ledger has seen no digest newer than the approved one"),
])
def test_skip_cooldown_refuses_what_the_cooldown_does_not_hold(paths, gbox, capsys,
                                                               seen, why) -> None:
    _ledger(paths, db=_entry(seen))
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    assert why in capsys.readouterr().err
    assert gbox.applied == [] and read_decisions(paths, NAME) == ()


def test_skip_cooldown_refuses_a_pinned_service(paths, gbox, capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    _pinned(paths, "db")
    capsys.readouterr()
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    err = capsys.readouterr().err
    assert "supply-chain approve myapp db" in err and "supply-chain unpin myapp db" in err
    # Without a service the pinned one is left out, and nothing else soaks.
    assert govern.skip_cooldown_locked(paths, NAME, None, "now", "operator") == 1
    assert "outside its pinned services (db)" in capsys.readouterr().err
    assert gbox.applied == []


def test_skip_cooldown_refuses_with_the_cooldown_off(paths, gbox, capsys) -> None:
    gbox.config["security"]["cooldown_hours"] = 0
    _ledger(paths, db=_entry((SOAKING,)))
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    assert "the cooldown is off" in capsys.readouterr().err


@pytest.mark.parametrize("reason, says", [
    (BlockReason.PAUSED, "boxmunge resume myapp"),
    (BlockReason.MIGRATING, "migration"),
])
def test_skip_cooldown_refuses_a_paused_or_migrating_project(paths, gbox, capsys, monkeypatch,
                                                             reason, says) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    block = Block(reason, {}, f"refused: {says}", "skipped")
    monkeypatch.setattr(govern, "is_blocked", lambda project, paths: block)
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    assert f"ERROR: refused: {says}" in capsys.readouterr().err
    assert gbox.applied == []


def test_skip_cooldown_refuses_a_monitor_stopped_project(paths, gbox, capsys,
                                                         monkeypatch) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    monkeypatch.setattr(govern, "is_monitor_stopped", lambda project, paths: True)
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    assert "boxmunge recover myapp" in capsys.readouterr().err


def test_skip_cooldown_refuses_digest_drift(paths, gbox, capsys, monkeypatch) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    monkeypatch.setattr(govern, "_drift", lambda p, project, ledger, quarantined: [
        "db: container myapp-db-1 runs sha256:x"])
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 1
    assert "digest drift" in capsys.readouterr().err
    assert gbox.applied == [] and read_decisions(paths, NAME) == ()


@pytest.fixture
def quarantined(paths, gbox, monkeypatch) -> list[str]:
    """A quarantined project: pulls and renders are recorded, nothing starts."""
    block = Block(BlockReason.QUARANTINED, {"cve_id": "CVE-2026-1"}, "quarantined", "skip")
    monkeypatch.setattr(govern, "is_blocked", lambda project, paths: block)
    calls: list[str] = []
    monkeypatch.setattr(govern, "pull_by_digest", lambda ref: calls.append(ref) or IMAGE)
    monkeypatch.setattr(govern, "guard_pull", lambda *a, **k: {})
    monkeypatch.setattr(govern, "render", lambda paths, target: calls.append("render"))
    return calls


def test_skip_cooldown_on_a_quarantined_project_approves_without_starting(
        paths, gbox, quarantined, capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)), cache=_entry((SOAKED,), ref=REDIS))
    assert govern.skip_cooldown_locked(paths, NAME, None, "the fix", "operator") == 0
    assert gbox.applied == []   # no apply_digests: nothing is recreated
    assert quarantined == [f"docker.io/library/redis@{D_NEW}", f"{PG_REPO}@{D_NEW}",
                           "render"]
    services = read_ledger(paths, NAME).services
    # The soaked one is approved by the cooldown: nothing else applies it here.
    assert (services["db"].approved.how, services["cache"].approved.how) == (
        "skip_cooldown", "cooldown")
    assert [d.service for d in read_decisions(paths, NAME)] == ["cache", "db"]
    out = capsys.readouterr().out
    assert ("approved db sha256:bbbbbbbbbbbb; run `boxmunge security resume myapp` to "
            "rescan and start it") in out


def test_following_the_alert_for_a_two_service_project(paths, gbox, quarantined,
                                                       fake_containers, monkeypatch,
                                                       capsys) -> None:
    """The alert's one command takes every service the cooldown holds, and
    can be run again for a digest seen later: the stopped containers of the
    services it approved are not drift."""
    new_image = "sha256:" + "d" * 64
    redis = "docker.io/library/redis"
    _ledger(paths, db=_entry((SOAKING,)), cache=_entry((SOAKING,), ref=REDIS))
    fake_containers.remove(NAME)
    for service in ("db", "cache"):
        fake_containers.run(NAME, service, IMAGE, running=False)
    for repo in (PG_REPO, redis):
        fake_containers.images[f"{repo}@{D_OLD}"] = LocalImage(IMAGE, ())
        fake_containers.images[f"{repo}@{D_NEW}"] = LocalImage(new_image, ())
        fake_containers.images[f"{repo}@{D_NEWER}"] = LocalImage(new_image, ())
    monkeypatch.setattr("boxmunge.supply_chain.notes._config", lambda paths: gbox.config)
    monkeypatch.setattr("boxmunge.supply_chain.notes._now", lambda: NOW)
    assert [n.service for n in cooldown_notes(paths, NAME)] == ["cache", "db"]
    assert govern.skip_cooldown_locked(paths, NAME, None, "the fix", "operator") == 0
    out = capsys.readouterr().out
    assert "approved cache" in out and "approved db" in out
    # A newer cache digest is seen later; the command is run again.
    update_ledger(paths, NAME, lambda ledger: replace(ledger, services={
        **ledger.services, "cache": replace(ledger.services["cache"], seen=(
            *ledger.services["cache"].seen, Seen(D_NEWER, NOW - timedelta(minutes=5), NOW - timedelta(minutes=5))))}))
    assert govern.skip_cooldown_locked(paths, NAME, None, "newer fix", "operator") == 0
    assert read_ledger(paths, NAME).services["cache"].approved.digest == D_NEWER
    # A running container on another image is drift, quarantine or not.
    fake_containers.run(NAME, "db", IMAGE, name="myapp-db-2")
    update_ledger(paths, NAME, lambda ledger: replace(ledger, services={
        **ledger.services, "db": replace(ledger.services["db"], seen=(
            *ledger.services["db"].seen, Seen(D_NEWER, NOW - timedelta(minutes=5), NOW - timedelta(minutes=5))))}))
    assert govern.skip_cooldown_locked(paths, NAME, "db", "again", "operator") == 1
    assert "myapp-db-2" in capsys.readouterr().err


def test_skip_cooldown_on_a_quarantined_project_refuses_an_open_install(
        paths, gbox, quarantined, monkeypatch, capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    monkeypatch.setattr(govern, "load_txn", lambda paths, project: "txn")
    monkeypatch.setattr(govern, "start_refusal",
                        lambda paths, project, txn, stale: "an install of v2 is open")
    assert govern.skip_cooldown_locked(paths, NAME, "db", "the fix", "operator") == 1
    assert "an install of v2 is open" in capsys.readouterr().err
    assert quarantined == []


def test_skip_cooldown_compares_the_digest_it_was_shown(paths, gbox, capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator", D_NEWER) == 1
    assert f"would apply {D_NEW}, not {D_NEWER}" in capsys.readouterr().err
    assert gbox.applied == [] and read_decisions(paths, NAME) == ()
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator", D_NEW) == 0
    assert gbox.applied == [({"db": D_NEW}, "skip_cooldown")]


TRUST_ID = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"


def _signs(repository: str):
    """A signature_check under which only `repository`'s digests verify."""
    def factory(paths, target, now):
        def check(entry, digest):
            if entry.repository != repository:
                return None
            return Verification(digest, "Example", now, "project", TRUST_ID)
        return check
    return factory


def test_skip_cooldown_honours_the_signature_check(paths, gbox, monkeypatch) -> None:
    """A digest whose publisher signature checks is approved as verified,
    and its Verification is recorded."""
    _ledger(paths, db=_entry((SOAKING,)), cache=_entry((SOAKING,), ref=REDIS))
    monkeypatch.setattr(govern, "signature_check", _signs(PG_REPO))
    assert govern.skip_cooldown_locked(paths, NAME, None, "now", "operator") == 0
    assert gbox.applied == [({"cache": D_NEW}, "skip_cooldown"), ({"db": D_NEW}, "verified")]
    assert read_ledger(paths, NAME).services["db"].verified.decision_id == TRUST_ID
    assert _tier(paths) is Tier.VERIFIED


def test_skip_cooldown_with_a_failed_signature_check_skips_as_asked(paths, gbox, monkeypatch,
                                                                   capsys) -> None:
    def factory(paths, target, now):
        def check(entry, digest):
            raise VerifyError("cosign verify x failed (exit 1): no matching signatures\nmore")
        return check
    _ledger(paths, db=_entry((SOAKING,)))
    monkeypatch.setattr(govern, "signature_check", factory)
    assert govern.skip_cooldown_locked(paths, NAME, "db", "now", "operator") == 0
    assert gbox.applied == [({"db": D_NEW}, "skip_cooldown")]
    assert ("db: signature check failed: cosign verify x failed (exit 1): no matching "
            "signatures; skipping its cooldown as asked") in capsys.readouterr().out


def test_a_failed_second_apply_names_what_the_first_applied(paths, gbox, monkeypatch,
                                                            capsys) -> None:
    _ledger(paths, db=_entry((SOAKING,)), cache=_entry((SOAKING,), ref=REDIS))
    monkeypatch.setattr(govern, "signature_check", _signs(PG_REPO))
    applied = []

    def apply(paths, target, digests, how):
        applied.append(how)
        if how == "verified":
            return {"status": "failed", "reason": "unhealthy: db", "applied": []}
        return {"status": "succeeded", "reason": None, "applied": sorted(digests)}
    monkeypatch.setattr(govern, "apply_digests", apply)
    assert govern.skip_cooldown_locked(paths, NAME, None, "now", "operator") == 1
    assert applied == ["skip_cooldown", "verified"]
    assert (f"unhealthy: db; already applied by this run: cache {D_NEW} (skip_cooldown)"
            in capsys.readouterr().err)


def test_a_failed_render_puts_the_previous_approval_back(paths, gbox, quarantined, capsys,
                                                         monkeypatch) -> None:
    _ledger(paths, db=_entry((SOAKING,)))
    before = read_ledger(paths, NAME)

    def broken(paths, target):
        raise ValueError("overlay refused")
    monkeypatch.setattr(govern, "render", broken)
    assert govern.skip_cooldown_locked(paths, NAME, "db", "the fix", "operator") == 1
    assert "render_failed: overlay refused; the previous approvals are back" in (
        capsys.readouterr().err)
    assert read_ledger(paths, NAME) == before


# --- accept-drift -----------------------------------------------------------

def _drifting(paths, fake_containers, *services: str, repo_digest: bool = True) -> None:
    """Each service's container runs RUNNING (pulled as D_NEWER), not its
    approved D_OLD (IMAGE); the nightly push reported exactly that."""
    _ledger(paths, **{s: _entry() for s in services})
    fake_containers.remove(NAME)
    lines = []
    for service in services:
        fake_containers.run(NAME, service, RUNNING,
                            repo_digests=(f"{PG_REPO}@{D_NEWER}",) if repo_digest else ())
        lines.append(f"{service}: " + drift_step(service, [DigestDrift(
            service, f"{NAME}-{service}-1", RUNNING, D_OLD, IMAGE)]).detail)
    fake_containers.images[f"{PG_REPO}@{D_OLD}"] = LocalImage(IMAGE, ())
    fake_containers.images[f"{PG_REPO}@{D_NEWER}"] = LocalImage(RUNNING, ())
    write_target_state(paths, NAME, {"drift": sorted(lines)})


def test_accept_drift_clears_block_and_tier_untrusted(paths, gbox, fake_containers,
                                                      capsys) -> None:
    _drifting(paths, fake_containers, "db")
    assert govern.accept_drift_locked(paths, NAME, "db", "hand-pulled hotfix", "operator") == 0
    assert gbox.applied == [({"db": D_NEWER}, "accept_drift")]
    (decision,) = read_decisions(paths, NAME)
    assert (decision.kind, decision.service, decision.digest) == ("accept_drift", "db", D_NEWER)
    assert (f"Accepted {NAME}/db: {NAME}-db-1 runs {D_NEWER} ({RUNNING}), now its approved "
            f"digest.") in capsys.readouterr().out
    assert _tier(paths) is Tier.UNTRUSTED
    # The drift is gone: what runs is what is approved.
    assert govern.accept_drift_locked(paths, NAME, "db", "again", "operator") == 1
    assert "has no digest drift" in capsys.readouterr().err


def test_accept_drift_refuses_a_drift_other_than_the_one_reported(paths, gbox,
                                                                  fake_containers,
                                                                  capsys) -> None:
    _drifting(paths, fake_containers, "db")
    write_target_state(paths, NAME, {"drift": ["db: container myapp-db-1 runs sha256:old"]})
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    err = capsys.readouterr().err
    assert "Reported: db: container myapp-db-1 runs sha256:old" in err
    assert f"Now: db: container myapp-db-1 runs {RUNNING}" in err
    assert "`boxmunge container-update myapp` reports it again" in err
    write_target_state(paths, NAME, {})
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    assert "Reported: none" in capsys.readouterr().err
    assert gbox.applied == [] and read_decisions(paths, NAME) == ()


def test_accept_drift_of_one_service_while_another_drifts(paths, gbox, fake_containers,
                                                          capsys) -> None:
    _drifting(paths, fake_containers, "db", "worker")
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    assert "worker of myapp drifts too" in capsys.readouterr().err
    assert gbox.applied == []
    assert govern.accept_drift_locked(paths, NAME, None, "hotfix", "operator") == 0
    assert gbox.applied == [({"db": D_NEWER, "worker": D_NEWER}, "accept_drift")]


def test_accept_drift_refuses_an_image_with_no_repo_digest(paths, gbox, fake_containers,
                                                           capsys) -> None:
    _drifting(paths, fake_containers, "db", repo_digest=False)
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    err = capsys.readouterr().err
    assert f"runs {RUNNING}, which has no registry digest for {PG_REPO}" in err
    assert "prod-deploy myapp" in err
    assert gbox.applied == []


def test_accept_drift_refuses_with_container_updates_off(paths, gbox, fake_containers,
                                                         capsys) -> None:
    _drifting(paths, fake_containers, "db")
    gbox.manifest["container_updates"] = {"enabled": False}
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    assert "container updates are off for myapp" in capsys.readouterr().err


def test_accept_drift_refuses_a_quarantined_project(paths, gbox, fake_containers, capsys,
                                                    monkeypatch) -> None:
    _drifting(paths, fake_containers, "db")
    block = Block(BlockReason.QUARANTINED, {}, "Project 'myapp' is CVE-quarantined.", "s")
    monkeypatch.setattr(govern, "is_blocked", lambda project, paths: block)
    assert govern.accept_drift_locked(paths, NAME, "db", "hotfix", "operator") == 1
    assert "CVE-quarantined" in capsys.readouterr().err


# --- actions and the deploy shell -------------------------------------------

GOVERN = ("supply_chain.skip_cooldown", "supply_chain.accept_drift")


def test_govern_actions_refuse_agents(paths) -> None:
    registry = build_registry()
    for name in GOVERN:
        action = registry.get(name)
        assert (action.tier, action.agent_allowed, action.supervisor_only, action.job,
                action.locks, action.cli) == (
            ApiTier.GOVERN, False, True, True, ("project",), "supply-chain"), name
        with pytest.raises(ActionError) as excinfo:
            make_invoker(paths).invoke(name, {"project": NAME, "reason": "now"},
                                       Principal.agent("x"))
        assert excinfo.value.code is ErrorCode.FORBIDDEN
        assert "not open to agents" in excinfo.value.message
        assert "reason is required" in action.param_check({"project": NAME})
        assert "reason is blank" in action.param_check({"project": NAME, "reason": " "})


@pytest.mark.parametrize("name", GOVERN)
def test_govern_actions_refuse_the_deploy_shell_operator(paths, name) -> None:
    params = {"project": NAME, "reason": "now"}
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke(name, params, Principal.operator("ssh"))
    assert excinfo.value.code is ErrorCode.FORBIDDEN
    assert excinfo.value.message == (
        f"{name} is supervisor-only: run it as the supervisor account: sudo boxmunge-server "
        f"job run {name} '{{\"project\": \"myapp\", \"reason\": \"now\"}}'")
    assert build_registry().get(name) in build_registry().available_to(
        Principal.operator("supervisor"))
    assert name not in {a.name for a in build_registry().available_to(Principal.operator())}


@pytest.fixture
def registered(paths, monkeypatch) -> list:
    """myapp registered; the decision cores record their calls, and whether
    the project lock was held around them."""
    import boxmunge.api.actions.supply_chain_decisions as decisions
    from boxmunge.fileutil import LockError, project_lock
    from boxmunge.project_registry import add_project
    add_project(NAME, paths)
    paths.project_dir(NAME).mkdir(parents=True, exist_ok=True)
    calls: list = []

    def core(*args):
        try:
            with project_lock(NAME, paths):
                held = False
        except LockError:
            held = True
        calls.append((args, held))
        return 0
    for name in ("skip_cooldown_locked", "accept_drift_locked"):
        monkeypatch.setattr(decisions, name, core)
    return calls


@pytest.mark.parametrize("name", GOVERN)
def test_the_supervisor_runs_them_inline_under_the_project_lock(paths, registered,
                                                                name) -> None:
    """Never queued: invoke runs the core in the supervisor's own process,
    holding the project lock the job would have taken."""
    result = make_invoker(paths).invoke(name, {"project": NAME, "reason": "now"},
                                        Principal.operator("supervisor"))
    assert (result.job, result.data) == (False, {})
    ((args, held),) = registered
    assert held and args[:5] == (paths, NAME, None, "now", "operator:supervisor")
    assert not list(paths.jobs_queue.glob("*.json")) if paths.jobs_queue.exists() else True


def test_a_failed_inline_core_is_a_failed_call(paths, registered, monkeypatch) -> None:
    import boxmunge.api.actions.supply_chain_decisions as decisions
    monkeypatch.setattr(decisions, "skip_cooldown_locked", lambda *a: 1)
    with pytest.raises(ActionError) as excinfo:
        make_invoker(paths).invoke(GOVERN[0], {"project": NAME, "reason": "now"},
                                   Principal.operator("supervisor"))
    assert excinfo.value.code is ErrorCode.FAILED
    assert "`supply-chain` exited 1" in excinfo.value.message


def test_other_govern_actions_stay_open_to_the_deploy_shell_operator() -> None:
    """supervisor_only is for the supply-chain decisions (these two and host-wide
    trust) and for approving a request for access: recover and the rest keep the
    operator over SSH."""
    only = {a.name for a in build_registry().actions() if a.supervisor_only}
    assert only == {*GOVERN, "supply_chain.trust_host", "supply_chain.untrust_host", "access.approve"}
    for name in ("project.recover", "project.abandon_install"):
        action = build_registry().get(name)
        assert (action.tier, action.supervisor_only) == (ApiTier.GOVERN, False)


def test_skip_cooldown_digest_needs_a_service() -> None:
    action = build_registry().get(GOVERN[0])
    assert "give service too" in action.param_check(
        {"project": NAME, "reason": "r", "digest": D_NEW})
    assert action.param_check({"project": NAME, "service": "db", "reason": "r",
                               "digest": D_NEW}) is None


def test_handlers_run_the_cores_as_the_principal(paths, monkeypatch) -> None:
    import boxmunge.api.actions.supply_chain_decisions as decisions
    from tests.api.test_actions_supply_chain_decisions import _ctx
    calls = []
    monkeypatch.setattr(decisions, "skip_cooldown_locked", lambda *a: calls.append(a) or 0)
    monkeypatch.setattr(decisions, "accept_drift_locked", lambda *a: calls.append(a) or 0)
    ctx = _ctx(paths, Principal.operator())
    registry = build_registry()
    registry.get(GOVERN[0]).handler({"project": NAME, "reason": "r"}, ctx)
    registry.get(GOVERN[1]).handler({"project": NAME, "service": "db", "reason": "r"}, ctx)
    actor = Principal.operator().id
    assert calls == [(paths, NAME, None, "r", actor, None), (paths, NAME, "db", "r", actor)]


@pytest.mark.parametrize("sub", ["skip-cooldown", "accept-drift"])
def test_the_deploy_shell_refuses_the_govern_forms(sub) -> None:
    assert "operator-only" in operator_only_reason("supply-chain", [sub, NAME, "--reason", "x"])
    assert operator_only_reason("supply-chain", ["approve", NAME]) is None


@pytest.mark.parametrize("name", GOVERN)
def test_the_deploy_shell_refuses_job_run_of_a_supervisor_only_action(name) -> None:
    args = ["run", "--detach", name, '{"project": "myapp", "reason": "x"}']
    assert operator_only_reason("job", args) == (
        f"{name} is supervisor-only: run it as the supervisor account: sudo boxmunge-server "
        f"job run --detach {name} '{{\"project\": \"myapp\", \"reason\": \"x\"}}'")
    assert operator_only_reason("job", ["run", "project.recover", "{}"]) is None
    assert operator_only_reason("job", ["run", "no.such", "{}"]) is None


# --- the quarantine alert's notes -------------------------------------------

def test_cooldown_notes_name_what_the_cooldown_holds(paths, gbox, monkeypatch) -> None:
    monkeypatch.setattr("boxmunge.supply_chain.notes._config", lambda paths: gbox.config)
    monkeypatch.setattr("boxmunge.supply_chain.notes._now", lambda: NOW)
    _ledger(paths, db=_entry((SOAKING,)), cache=_entry((SOAKED,), ref=REDIS),
            web=_entry(), pinned=_entry((SOAKING,)), own=_entry((SOAKING,), how="compose"))
    _pinned(paths, "pinned")
    assert cooldown_notes(paths, NAME) == (
        CooldownNote("cache", D_NEW, NOW - timedelta(days=1, hours=1), True),
        CooldownNote("db", D_NEW, NOW + timedelta(hours=21), False))
    gbox.config["security"]["cooldown_hours"] = 0
    assert cooldown_notes(paths, NAME) == ()


def test_the_quarantine_alert_carries_the_notes_or_says_they_failed(paths, monkeypatch) -> None:
    from types import SimpleNamespace

    from boxmunge.cve.alerting import Alert
    from boxmunge.cve.policy import Disposition
    sent, formatted = [], []
    hit = SimpleNamespace(disposition=SimpleNamespace(disposition=Disposition.QUARANTINE))
    monkeypatch.setattr(security_enforce, "send_alerts", lambda alerts, p: sent.extend(alerts))
    monkeypatch.setattr(security_enforce, "findings_by_key", lambda d: {"k": hit})
    monkeypatch.setattr(security_enforce, "format_quarantine_alert",
                        lambda project, hits, cooldown: formatted.append(cooldown) or Alert(
                            kind="quarantine", title="t", body="body", priority=1))
    note = CooldownNote("db", D_NEW, NOW, False)
    monkeypatch.setattr(security_enforce, "cooldown_notes", lambda p, project: (note,))
    security_enforce.announce_quarantine(paths, NAME, ())
    assert formatted == [(note,)] and sent[-1].body == "body"

    def broken(p, project):
        raise OSError("bad ledger")
    monkeypatch.setattr(security_enforce, "cooldown_notes", broken)
    security_enforce.announce_quarantine(paths, NAME, ())
    assert formatted[-1] == ()
    assert sent[-1].body.startswith("body\n\nCould not read what the supply-chain cooldown "
                                    "holds for myapp (bad ledger)")



def test_skip_cooldown_still_applies_under_the_manual_stance(
        paths, gbox, monkeypatch) -> None:
    """manual holds unattended moves only: the operator's skip-cooldown is
    itself an explicit approval, and the quarantine alert still names the
    soaking digest it would apply."""
    gbox.manifest = {"project": NAME,
                     "security": {"update_stance": "manual", "cooldown_hours": 24}}
    _ledger(paths, db=_entry((SOAKING,)))
    monkeypatch.setattr("boxmunge.supply_chain.notes._config", lambda paths: gbox.config)
    monkeypatch.setattr("boxmunge.supply_chain.notes._now", lambda: NOW)
    assert [n.service for n in cooldown_notes(paths, NAME)] == ["db"]
    assert govern.skip_cooldown_locked(paths, NAME, "db", "the fix", "operator") == 0
    assert gbox.applied == [({"db": D_NEW}, "skip_cooldown")]
    (decision,) = read_decisions(paths, NAME)
    assert (decision.kind, decision.service, decision.digest) == ("skip_cooldown", "db", D_NEW)


def _left():
    """D_NEW soaked and named through its window; the tag is back on the
    approved digest since."""
    entry = _entry((SOAKED,), ref=REDIS)
    return replace(entry, seen=tuple(
        replace(s, last_seen=NOW - timedelta(hours=1)) if s.digest == D_OLD else s
        for s in entry.seen))


def test_skip_cooldown_does_not_approve_a_soaked_digest_the_tag_left(
        paths, gbox, quarantined, capsys) -> None:
    """The quarantine path follows the nightly's rule: a soaked digest is
    approved only while its tag still names it."""
    _ledger(paths, cache=_left())
    assert govern.skip_cooldown_locked(paths, NAME, "cache", "the fix", "operator") == 1
    err = capsys.readouterr().err
    assert "no longer names it" in err and "applies it at its next run" not in err
    assert quarantined == []
