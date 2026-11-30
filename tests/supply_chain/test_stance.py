# SPDX-License-Identifier: Apache-2.0
"""security.update_stance: manual holds every registry service and base."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import yaml

from boxmunge.api.dev.fixture import make_fixture
from boxmunge.security_overlay import SecurityValidationError, validate_security_block
from boxmunge.supply_chain.decisions import Decision, add_decision
from boxmunge.supply_chain.gate import Running, Step, StepKind, plan_target, to_apply
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, update_ledger
from boxmunge.supply_chain.nightly_notice import TargetOutcome, digest_alert
from boxmunge.supply_chain.settings import update_stance, validate_stance
from boxmunge.supply_chain.stance import MANUAL, NOT_HELD, PINNED, Held, held
from boxmunge.supply_chain.tiers import Tier, derive
from boxmunge.supply_chain.views import project_view

D1, D2 = ("sha256:" + c * 64 for c in "12")
IMAGE = "sha256:" + "f" * 64
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
T0 = NOW - timedelta(days=10)


@pytest.fixture
def box(tmp_path):
    return make_fixture(tmp_path / "box", now=NOW)


def _entry(ref: str = "postgres:16-alpine", seen: tuple[Seen, ...] = ()) -> Entry:
    return Entry(ref=ref, repository="docker.io/library/" + ref.split(":")[0],
                 approved=Approval(D1, "deploy", T0), image_id=IMAGE,
                 seen=(Seen(D1, T0, T0), *seen), last_failed=None, verified=None)


def _manual(paths, project: str = "shop") -> None:
    path = paths.project_manifest(project)
    manifest = yaml.safe_load(path.read_text())
    manifest.setdefault("security", {})["update_stance"] = "manual"
    path.write_text(yaml.safe_dump(manifest))


@pytest.mark.parametrize("value", ["auto", "manual"])
def test_stance_values(value) -> None:
    assert validate_stance(value) is None
    validate_security_block({"update_stance": value}, "project")
    assert update_stance({"security": {"update_stance": value}}) == value


@pytest.mark.parametrize("bad", ["Manual", "AUTO", "", True, False, None, 1, ["manual"]])
def test_stance_values_refused(bad) -> None:
    problem = validate_stance(bad)
    assert problem is not None and "security.update_stance" in problem
    assert "auto" in problem and "manual" in problem
    with pytest.raises(SecurityValidationError, match="update_stance"):
        validate_security_block({"update_stance": bad}, "project")


def test_stance_is_project_only_and_defaults_to_auto() -> None:
    with pytest.raises(SecurityValidationError, match="only valid at the project level"):
        validate_security_block({"update_stance": "manual"}, "service:web")
    assert update_stance({}) == "auto"
    assert update_stance({"security": {"profile": "default"}}) == "auto"


def test_held_is_pins_union_everything_under_manual(box) -> None:
    add_decision(box, "shop", Decision(
        id="01JD0000000000000000000000", kind="pin", project="shop", service="web",
        repository=None, digest=D1, identity=None, reason="hold", attestation=None,
        actor="operator", created_at=NOW))
    auto = held(box, "shop", "auto")
    assert (auto.why("web"), auto.why("db"), "db" in auto) == (PINNED, None, False)
    manual = held(box, "shop", "manual")
    # A pin names its own decision; everything else is held by the stance.
    assert (manual.why("web"), manual.why("db"), manual.why("api")) == (PINNED, MANUAL, MANUAL)
    assert NOT_HELD.why("caddy") is None and "caddy" not in NOT_HELD


def test_manual_makes_every_service_pending_and_tier_pinned(box) -> None:
    soaked = (Seen(D2, NOW - timedelta(days=2), NOW - timedelta(days=1)),)
    ledger = Ledger("shop", {"db": _entry(seen=soaked), "cache": _entry("redis:7", soaked)},
                    {})
    running = {s: Running(e.ref, IMAGE) for s, e in ledger.services.items()}
    manual = Held(manual=True, pinned=frozenset())
    _, steps = plan_target(ledger, running, now=NOW, hours=24, held=manual.why,
                           verified=lambda entry, d: None, probe=lambda ref: D2, pull=None)
    assert [(s.service, s.kind, s.digest, s.held) for s in steps] == [
        ("cache", StepKind.PENDING, D2, MANUAL), ("db", StepKind.PENDING, D2, MANUAL)]
    assert "manual update stance" in steps[0].detail
    assert "supply-chain approve" in steps[0].detail
    assert to_apply(steps) == {}
    # The same digests apply under auto: the stance is the only difference.
    _, steps = plan_target(ledger, running, now=NOW, hours=24, held=NOT_HELD.why,
                           verified=lambda entry, d: None, probe=lambda ref: D2, pull=None)
    assert to_apply(steps) == {"cache": (D2, "cooldown"), "db": (D2, "cooldown")}

    tier = derive("db", _entry(seen=soaked), build=False, patched=False, hours=24,
                  held=MANUAL, updates_enabled=True, drift=False, now=NOW, bases={})
    assert (tier.tier, tier.soak) == (Tier.PINNED, "pending")
    assert tier.why.startswith("manual update stance")

    update_ledger(box, "shop", lambda _: Ledger("shop", {"web": _entry(seen=soaked)}, {}))
    _manual(box)
    services = {s["service"]: s for s in project_view(box, "shop", NOW)["services"]}
    web = services["web"]
    assert (web["tier"], web["soak"]) == ("pinned", "pending")
    assert web["why"].startswith("manual update stance")


def test_manual_base_move_is_pending_not_rebuilt(box) -> None:
    """A build service's moved base is held like a registry service: its
    tier shows pinned (manual update stance), and the gate's judgement of
    it (the one rule the base rebuild shares) is PENDING, never APPLY."""
    base = _entry("python:3.13-alpine", (Seen(D2, NOW - timedelta(days=2), NOW - timedelta(days=2)),))
    manual = Held(manual=True, pinned=frozenset())
    assert manual.why("api") == MANUAL  # a build service: no registry entry of its own
    tier = derive("api", None, build=True, patched=False, hours=24, held=manual.why("api"),
                  updates_enabled=True, drift=False, now=NOW,
                  bases={"python:3.13-alpine": base})
    assert tier.tier is Tier.BUILT
    assert tier.base_tiers == {"python:3.13-alpine": Tier.PINNED}
    _, (step,) = plan_target(Ledger("shop", {"api": base}, {}),
                             {"api": Running(base.ref, IMAGE)}, now=NOW, hours=24,
                             held=manual.why, verified=lambda entry, d: None,
                             probe=lambda ref: D2, pull=None)
    assert (step.kind, step.held) == (StepKind.PENDING, MANUAL)


def test_pending_listed_in_nightly_notice_quietly() -> None:
    steps = (Step("db", StepKind.PENDING, D2, None, None, "d", held=MANUAL),
             Step("web", StepKind.PENDING, D2, None, None, "d", held=PINNED))
    alert = digest_alert([TargetOutcome("shop", steps, ())])
    assert alert is not None and alert.priority == -1
    assert alert.body.splitlines() == [
        "shop/db: 222222222222 pending (manual update stance)",
        "shop/web: 222222222222 pending (pinned)",
    ]
