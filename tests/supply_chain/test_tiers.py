# SPDX-License-Identifier: Apache-2.0
"""Protection tiers: every branch of derive, in its order."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.ledger import Approval, Entry, Seen, Verification
from boxmunge.supply_chain.refs import frontend_key
from boxmunge.supply_chain.tiers import Tier, derive

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
NOW = T0 + timedelta(hours=2)
A, B, C = ("sha256:" + c * 64 for c in "abc")


def _entry(how="cooldown", *, approved=A, ref="postgres:16-alpine", seen=(), verified=None):
    return Entry(ref=ref, repository="docker.io/library/postgres",
                 approved=Approval(approved, how, T0) if approved else None,
                 image_id=None, seen=(Seen(A, T0, T0), *seen), last_failed=None,
                 verified=verified)


def _derive(entry, **over):
    args = dict(build=False, patched=False, hours=24, held=None, updates_enabled=True,
                drift=False, now=NOW, bases={})
    args.update(over)
    return derive("db", entry, **args)


SIGNED = Verification(A, "example-publisher", T0, "baseline", None)

CASES = [
    ("build", None, {"build": True}, Tier.BUILT),
    ("patched", _entry(), {"patched": True, "bases": {"postgres:16-alpine": _entry()}},
     Tier.BUILT),
    ("build-beats-drift", None, {"build": True, "drift": True}, Tier.BUILT),
    ("drift", _entry(verified=SIGNED), {"drift": True}, Tier.UNTRUSTED),
    ("no-entry", None, {}, Tier.UNTRUSTED),
    ("not-identified", _entry(approved=None), {}, Tier.UNTRUSTED),
    ("skip-cooldown", _entry("skip_cooldown"), {}, Tier.UNTRUSTED),
    ("accept-drift", _entry("accept_drift"), {}, Tier.UNTRUSTED),
    ("cooldown-off", _entry("deploy"), {"hours": 0}, Tier.UNTRUSTED),
    ("cooldown-off-held-stays-pinned", _entry(), {"hours": 0, "held": "pinned"}, Tier.PINNED),
    ("cooldown-off-compose-stays-pinned", _entry("compose"), {"hours": 0}, Tier.PINNED),
    ("cooldown-off-updates-off-stays-pinned", _entry(), {"hours": 0, "updates_enabled": False},
     Tier.PINNED),
    ("cooldown-off-verified-stays-verified", _entry(verified=SIGNED), {"hours": 0},
     Tier.VERIFIED),
    ("compose-digest", _entry("compose"), {}, Tier.PINNED),
    ("held", _entry(verified=SIGNED), {"held": "pinned"}, Tier.PINNED),
    ("updates-off", _entry(), {"updates_enabled": False}, Tier.PINNED),
    ("verified", _entry(verified=SIGNED), {}, Tier.VERIFIED),
    ("verified-other-digest", _entry(verified=Verification(B, "x", T0, "baseline", None)), {}, Tier.COOLDOWN),
    ("cooldown", _entry("deploy"), {}, Tier.COOLDOWN),
]


@pytest.mark.parametrize(("entry", "over", "tier"), [c[1:] for c in CASES],
                         ids=[c[0] for c in CASES])
def test_derive_branches(entry, over, tier) -> None:
    result = _derive(entry, **over)
    assert result.tier is tier and result.why and result.service == "db"


def test_floating_tag_flag_does_not_change_tier() -> None:
    pinned = _derive(_entry(ref="postgres:16-alpine"))
    floating = _derive(_entry(ref="postgres:latest"))
    assert (pinned.floating_tag, floating.floating_tag) == (False, True)
    assert pinned.tier is floating.tier is Tier.COOLDOWN
    assert _derive(_entry(ref="postgres")).floating_tag


def test_built_shows_base_tiers() -> None:
    bases = {"python:3.13-alpine": _entry(ref="python:3.13-alpine"),
             "node:latest": _entry(ref="node:latest", approved=None)}
    built = _derive(None, build=True, bases=bases)
    assert built.tier is Tier.BUILT and built.soak == "none"
    assert dict(built.base_tiers) == {"node:latest": Tier.UNTRUSTED,
                                      "python:3.13-alpine": Tier.COOLDOWN}
    assert built.floating_tag
    patched = _derive(_entry(verified=SIGNED), patched=True,
                      bases={"postgres:16-alpine": _entry(verified=SIGNED)})
    assert dict(patched.base_tiers) == {"postgres:16-alpine": Tier.VERIFIED}


@pytest.mark.parametrize(("ref", "floating"), [("docker/dockerfile:1", False), ("docker/dockerfile", True)])
def test_a_built_service_shows_the_tier_of_its_frontend(ref, floating) -> None:
    """A `# syntax=` line is recorded among the bases under a key that is no image reference."""
    key = frontend_key(ref)
    built = _derive(None, build=True, bases={key: _entry(ref=key)})
    assert built.tier is Tier.BUILT and built.floating_tag is floating
    assert dict(built.base_tiers) == {key: Tier.COOLDOWN}


def test_a_patched_service_with_no_ledger_entry_has_an_untrusted_base() -> None:
    patched = _derive(None, patched=True, bases={"postgres:16": None})
    assert patched.tier is Tier.BUILT
    assert dict(patched.base_tiers) == {"postgres:16": Tier.UNTRUSTED}


def test_unidentified_is_untrusted_and_says_why() -> None:
    missing = _derive(None)
    assert missing.tier is Tier.UNTRUSTED and "not yet identified" in missing.why
    unknown = _derive(_entry(approved=None))
    assert unknown.tier is Tier.UNTRUSTED
    assert "not yet identified" in unknown.why and "docker.io/library/postgres" in unknown.why
    assert unknown.soak == "none" and unknown.clears_at is None


def test_soaking_reports_when_it_clears() -> None:
    result = _derive(_entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),)))
    assert result.tier is Tier.COOLDOWN and result.soak == "soaking"
    assert result.clears_at == T0 + timedelta(hours=24)


def test_a_soaked_digest_is_soaked_and_shown_before_a_newer_soaking_one() -> None:
    named = Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=29))
    entry = _entry(seen=(named, Seen(C, T0 + timedelta(hours=29), T0 + timedelta(hours=29))))
    result = _derive(entry, now=T0 + timedelta(hours=30))
    assert result.soak == "soaked"
    assert result.clears_at == T0 + timedelta(hours=24)


def test_verified_still_shows_a_newer_digest_soaking() -> None:
    result = _derive(_entry(verified=SIGNED, seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),)))
    assert (result.tier, result.soak) == (Tier.VERIFIED, "soaking")


def test_cooldown_off_has_no_soak() -> None:
    result = _derive(_entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),)), hours=0)
    assert (result.soak, result.clears_at) == ("none", None)


def test_a_held_service_with_a_digest_still_soaking_is_soaking_not_pending() -> None:
    result = _derive(_entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),)), held="pinned")
    assert (result.tier, result.soak, result.clears_at) == (
        Tier.PINNED, "soaking", T0 + timedelta(hours=24))


def test_a_held_service_with_a_soaked_digest_is_pending() -> None:
    named = Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=30))
    result = _derive(_entry(seen=(named,)), held="pinned", now=T0 + timedelta(hours=30))
    assert (result.tier, result.soak, result.clears_at) == (Tier.PINNED, "pending", None)


def test_a_tag_that_moved_on_before_its_cooldown_shows_moved_on() -> None:
    """The tag names a digest that is neither soaking nor approved: the one
    it moved on from shows; a newer digest the tag names shows soaking."""
    entry = _entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),))
    assert _derive(entry, now=T0 + timedelta(hours=30)).soak == "moved_on"
    entry = _entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)), Seen(C, T0 + timedelta(hours=29), T0 + timedelta(hours=29))))
    assert _derive(entry, now=T0 + timedelta(hours=30)).soak == "soaking"


def test_a_held_service_with_a_newer_digest_and_the_cooldown_off_is_pending() -> None:
    result = _derive(_entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=1)),)), held="pinned", hours=0)
    assert (result.tier, result.soak, result.clears_at) == (Tier.PINNED, "pending", None)
    assert _derive(_entry(), held="pinned", hours=0).soak == "none"


def test_nothing_newer_is_not_soaking() -> None:
    assert _derive(_entry()).soak == "none"


def test_now_must_be_aware() -> None:
    with pytest.raises(ValueError):
        _derive(_entry(), now=datetime(2026, 12, 1))


def test_a_soaked_digest_the_tag_left_is_not_shown_as_soaked_or_pending() -> None:
    """B stayed named through its window, then the tag moved to C: B is not
    what applies, so it shows neither soaked nor pending; C is soaking."""
    entry = _entry(seen=(Seen(B, T0 + timedelta(hours=1), T0 + timedelta(hours=26)),
                         Seen(C, T0 + timedelta(hours=28), T0 + timedelta(hours=28))))
    for held in (None, "pinned"):
        result = _derive(entry, now=T0 + timedelta(hours=30), held=held)
        assert result.soak == "soaking"
        assert result.clears_at == T0 + timedelta(hours=51)
