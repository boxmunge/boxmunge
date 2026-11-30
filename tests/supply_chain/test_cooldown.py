# SPDX-License-Identifier: Apache-2.0
"""The first-seen cooldown arithmetic."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.supply_chain.cooldown import (
    SOAK_TICK_SLACK, clears_at, is_candidate, moved_on, moved_on_text, newest_soaked, soaked,
    soaking,
)
from boxmunge.supply_chain.ledger import Approval, Entry, Seen, approve

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)
A, B, C = ("sha256:" + c * 64 for c in "abc")


def _named(digest: str, first: datetime) -> Seen:
    """Seen first at `first` and still named by the tag a day later."""
    return Seen(digest, first, first + DAY)


def _entry(seen, approved=A, last_failed=None, at=T0) -> Entry:
    return Entry(ref="nightly:latest", repository="docker.io/library/nightly",
                 approved=Approval(approved, "deploy", at) if approved else None,
                 image_id=None, seen=tuple(seen), last_failed=last_failed, verified=None)


def test_soaked_at_first_seen_plus_hours_minus_slack() -> None:
    seen = Seen(A, T0, T0)
    assert SOAK_TICK_SLACK == timedelta(hours=1)
    assert clears_at(seen, 24) == datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)
    assert soaked(seen, datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc), 24)
    assert not soaked(seen, datetime(2026, 12, 2, 2, 9, tzinfo=timezone.utc), 24)


def test_a_tag_that_moves_every_night_applies_nothing_and_says_so() -> None:
    """A publisher pushing every night: no digest is seen named through its
    cooldown, so none applies, and moved_on names the one that soaked."""
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + DAY), Seen(C, T0 + 2 * DAY, T0 + 2 * DAY)])
    now = T0 + 2 * DAY
    assert newest_soaked(entry, now, 24) is None
    assert soaking(entry, now, 24) == Seen(C, T0 + 2 * DAY, T0 + 2 * DAY)
    assert moved_on(entry, now, 24, C) == Seen(B, T0 + DAY, T0 + DAY)
    text = moved_on_text(Seen(B, T0 + DAY, T0 + DAY))
    assert text.startswith(f"the tag moved on before {B} finished its cooldown; nothing applied")
    assert "supply-chain trust" in text and "approve" in text and "less volatile tag" in text


def test_a_weekly_tag_applies_after_its_cooldown() -> None:
    """Named on a later probe past its window: it stayed published."""
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + 4 * DAY), Seen(C, T0 + 8 * DAY, T0 + 8 * DAY)])
    assert newest_soaked(entry, T0 + 8 * DAY, 24) == entry.seen[1]
    assert moved_on(entry, T0 + 8 * DAY, 24, C) is None


def test_last_failed_is_not_offered_again() -> None:
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + DAY)], last_failed=B)
    assert newest_soaked(entry, T0 + 5 * DAY, 24) is None


def test_nothing_first_seen_before_a_failure_is_offered_again() -> None:
    """A tag flapping B, C, B: C failed after B had, so B (first seen
    before C) is never brought back; a digest first seen after C is."""
    entry = _entry([Seen(A, T0, T0), _named(B, T0 + DAY), _named(C, T0 + 2 * DAY)], last_failed=C)
    assert newest_soaked(entry, T0 + 5 * DAY, 24) is None
    assert not is_candidate(entry, B)
    d = _named(B.replace("b", "d"), T0 + 3 * DAY)
    later = Entry(**{**entry.__dict__, "seen": (*entry.seen, d)})
    assert newest_soaked(later, T0 + 5 * DAY, 24) == d


def test_the_approved_digest_is_not_a_candidate() -> None:
    entry = _entry([Seen(A, T0, T0)])
    assert newest_soaked(entry, T0 + 5 * DAY, 24) is None
    assert soaking(_entry([Seen(A, T0, T0)]), T0, 24) is None


def test_zero_hours_is_off() -> None:
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + DAY)])
    assert newest_soaked(entry, T0 + DAY, 0) is None
    assert soaking(entry, T0 + DAY, 0) is None


def test_never_offers_a_digest_older_than_the_approved_one() -> None:
    """The gate approved B: A, seen before it, is not a way back."""
    entry = _entry([Seen(A, T0, T0), _named(B, T0 + DAY), _named(C, T0 + 2 * DAY)],
                   approved=B, at=T0 + 2 * DAY)
    assert newest_soaked(entry, T0 + 2 * DAY + timedelta(minutes=5), 24) is None
    assert newest_soaked(entry, T0 + 3 * DAY, 24) == _named(C, T0 + 2 * DAY)


def test_a_deploy_of_the_newest_drops_the_older_candidates() -> None:
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + DAY), Seen(C, T0 + 2 * DAY, T0 + 2 * DAY)])
    entry = approve(entry, C, "deploy", T0 + 2 * DAY + timedelta(hours=1), None)
    assert newest_soaked(entry, T0 + 3 * DAY, 24) is None
    assert soaking(entry, T0 + 2 * DAY + timedelta(hours=2), 24) is None


def test_an_approved_digest_never_seen_dates_from_its_approval() -> None:
    named = Seen(B, T0 + 2 * DAY, T0 + 3 * DAY)
    entry = replace(_entry([Seen(A, T0, T0), named], approved=C, at=T0 + DAY))
    assert newest_soaked(entry, T0 + 4 * DAY, 24) == named


@pytest.mark.parametrize("hours", [-1, 73, True, 1.5])
def test_hours_outside_the_range_are_refused(hours) -> None:
    entry = _entry([Seen(B, T0 + DAY, T0 + DAY)])
    for call in (lambda: newest_soaked(entry, T0, hours), lambda: soaking(entry, T0, hours),
                 lambda: clears_at(Seen(B, T0, T0), hours),
                 lambda: soaked(Seen(B, T0, T0), T0, hours)):
        with pytest.raises(ValueError, match="cooldown_hours"):
            call()


def test_a_digest_seen_at_one_probe_only_is_not_eligible() -> None:
    """SUPPLY-04: M named around one probe, the approved A stable before it."""
    stable = Seen(A, T0 - 5 * DAY, T0)
    entry = _entry([stable, Seen(B, T0 + DAY, T0 + DAY), Seen(C, T0 + 2 * DAY, T0 + 2 * DAY)], at=T0 - 5 * DAY)
    assert newest_soaked(entry, T0 + 2 * DAY, 24) is None
    assert moved_on(entry, T0 + 2 * DAY, 24, C) == Seen(B, T0 + DAY, T0 + DAY)


def test_named_at_the_end_of_its_window_is_eligible() -> None:
    stable = Seen(A, T0 - 5 * DAY, T0)
    entry = _entry([stable, Seen(B, T0 + DAY, T0 + 2 * DAY)], at=T0 - 5 * DAY)
    assert newest_soaked(entry, T0 + 2 * DAY, 24) == entry.seen[1]
    assert moved_on(entry, T0 + 2 * DAY, 24, B) is None


def test_a_longer_cooldown_needs_the_whole_window_named() -> None:
    """72h: named for one day of three, then the tag moved on."""
    stable = Seen(A, T0 - 9 * DAY, T0)
    part = Seen(B, T0 + DAY, T0 + 2 * DAY)
    entry = _entry([stable, part, Seen(C, T0 + 3 * DAY, T0 + 3 * DAY)], at=T0 - 9 * DAY)
    assert newest_soaked(entry, T0 + 5 * DAY, 72) is None
    whole = Seen(B, T0 + DAY, T0 + 4 * DAY)
    entry = _entry([stable, whole], at=T0 - 9 * DAY)
    assert newest_soaked(entry, T0 + 4 * DAY, 72) == whole


def test_moved_on_is_told_once_and_never_when_the_tag_is_back_on_the_approved() -> None:
    entry = _entry([Seen(A, T0, T0), Seen(B, T0 + DAY, T0 + DAY), Seen(C, T0 + 2 * DAY, T0 + 9 * DAY)])
    assert moved_on(entry, T0 + 2 * DAY, 24, C) == Seen(B, T0 + DAY, T0 + DAY)
    assert moved_on(entry, T0 + 3 * DAY, 24, C) is None          # told the night before
    assert moved_on(entry, T0 + 2 * DAY, 24, A) is None          # back on the approved
