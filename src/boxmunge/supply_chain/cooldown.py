# SPDX-License-Identifier: Apache-2.0
"""The first-seen cooldown: how long a new digest waits before an
unattended change may apply it.

The clock is when this box first saw the digest (ledger `seen`), not when
the publisher says it was built. A digest is soaked once
`first_seen + hours - SOAK_TICK_SLACK` has passed: the slack lets the
nightly tick that saw it come round again a few minutes early and still
apply it, rather than wait another day.

Only digests first seen after the approved one are candidates: the box
never moves back to a digest older than the one it runs (an approved
digest missing from `seen` dates from when it was approved).

A publisher that pushes a new digest every night never leaves a soaked
"newest" digest, so the candidate is the newest digest that has soaked,
even when a newer one is still soaking.

`hours == 0` turns the cooldown off. Nothing is then "soaked" or
"soaking": the gate applies the newest digest seen.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from boxmunge.supply_chain.ledger import Entry, Seen
from boxmunge.supply_chain.settings import cooldown_problem

SOAK_TICK_SLACK = timedelta(hours=1)


def _hours(hours: int) -> int:
    problem = cooldown_problem(hours)
    if problem is not None:
        raise ValueError(problem)
    return hours


def clears_at(seen: Seen, hours: int) -> datetime:
    """When `seen` has soaked under an `hours` cooldown."""
    _hours(hours)
    return seen.first_seen + timedelta(hours=hours) - SOAK_TICK_SLACK


def soaked(seen: Seen, now: datetime, hours: int) -> bool:
    return now >= clears_at(seen, hours)


def _candidates(entry: Entry) -> list[Seen]:
    """The seen digests a change could move to: first seen after the
    approved one, and not the one whose apply last failed."""
    candidates = [s for s in entry.seen if s.digest != entry.last_failed]
    if entry.approved is None:
        return candidates
    approved = entry.approved
    since = next((s.first_seen for s in entry.seen if s.digest == approved.digest),
                 approved.at)
    return [s for s in candidates if s.first_seen > since]


def newest_soaked(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The most recently first-seen candidate that has soaked; None when
    none has, or when the cooldown is off (`hours == 0`)."""
    if _hours(hours) == 0:
        return None
    done = [s for s in _candidates(entry) if soaked(s, now, hours)]
    return max(done, key=lambda s: s.first_seen, default=None)


def soaking(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The newest candidate still waiting out the cooldown; None when there
    is none, or when the cooldown is off."""
    if _hours(hours) == 0:
        return None
    waiting = [s for s in _candidates(entry) if not soaked(s, now, hours)]
    return max(waiting, key=lambda s: s.first_seen, default=None)
