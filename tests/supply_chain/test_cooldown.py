# SPDX-License-Identifier: Apache-2.0
"""The first-seen cooldown arithmetic."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from boxmunge.supply_chain.cooldown import (
    SOAK_TICK_SLACK, clears_at, newest_soaked, soaked, soaking,
)
from boxmunge.supply_chain.ledger import Approval, Entry, Seen

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)
A, B, C = ("sha256:" + c * 64 for c in "abc")


def _entry(seen, approved=A, last_failed=None) -> Entry:
    return Entry(ref="nightly:latest", repository="docker.io/library/nightly",
                 approved=Approval(approved, "deploy", T0) if approved else None,
                 image_id=None, seen=tuple(seen), last_failed=last_failed, verified=None)


def test_soaked_at_first_seen_plus_hours_minus_slack() -> None:
    seen = Seen(A, T0)
    assert SOAK_TICK_SLACK == timedelta(hours=1)
    assert clears_at(seen, 24) == datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)
    assert soaked(seen, datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc), 24)
    assert not soaked(seen, datetime(2026, 12, 2, 2, 9, tzinfo=timezone.utc), 24)


def test_daily_republish_still_applies_the_newest_soaked_digest() -> None:
    """A publisher pushing every night: the newest digest that has soaked
    (B) is applied, though a newer one (C) appeared since."""
    entry = _entry([Seen(A, T0), Seen(B, T0 + DAY), Seen(C, T0 + 2 * DAY)])
    now = T0 + 2 * DAY
    assert newest_soaked(entry, now, 24) == Seen(B, T0 + DAY)
    assert soaking(entry, now, 24) == Seen(C, T0 + 2 * DAY)


def test_last_failed_is_not_offered_again() -> None:
    entry = _entry([Seen(A, T0), Seen(B, T0 + DAY), Seen(C, T0 + 2 * DAY)], last_failed=C)
    assert newest_soaked(entry, T0 + 5 * DAY, 24) == Seen(B, T0 + DAY)
    entry = _entry([Seen(A, T0), Seen(B, T0 + DAY)], last_failed=B)
    assert newest_soaked(entry, T0 + 5 * DAY, 24) is None


def test_the_approved_digest_is_not_a_candidate() -> None:
    entry = _entry([Seen(A, T0)])
    assert newest_soaked(entry, T0 + 5 * DAY, 24) is None
    assert soaking(_entry([Seen(A, T0)]), T0, 24) is None


def test_zero_hours_is_off() -> None:
    entry = _entry([Seen(A, T0), Seen(B, T0 + DAY)])
    assert newest_soaked(entry, T0 + DAY, 0) is None
    assert soaking(entry, T0 + DAY, 0) is None
