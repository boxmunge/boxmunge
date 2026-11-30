# SPDX-License-Identifier: Apache-2.0
"""The first-seen cooldown: how long a new digest waits before an
unattended change may apply it.

The clock is when this box first saw the tag name the digest (ledger
`seen`), not when the publisher says it was built. A digest is soaked once
`first_seen + hours - SOAK_TICK_SLACK` has passed (clears_at): the slack
lets the nightly tick that saw it come round again a few minutes early and
still apply it, rather than wait another day.

A soaked digest is applied only when the box saw it stay published
(eligible), so a tag pointed at a digest only around one probe (or served
so to this box alone) applies nothing:

- the box saw the tag name it at the end of its cooldown: its `last_seen`
  is at or after its clears_at (the tag still names it now, or a later
  probe saw it past the window); or
- the tag names a new digest on every probe (a nightly publisher): the
  digest was seen on one probe only, and so was the digest seen just
  before it, on the probe before (at most NEXT_PROBE earlier).

A tag that moves once a day therefore still progresses: each digest is
applied a cooldown after it appeared. What this cannot tell apart is an
attacker who replaces one night's digest of a tag that already moves on
every probe; a trusted publisher signature (gate: `how=verified`) is the
control for that.

Only digests first seen after the approved one are candidates: the box
never moves back to a digest older than the one it runs (an approved
digest missing from `seen` dates from when it was approved). Nor to one
first seen at or before the digest whose apply last failed.

A publisher that pushes a new digest every night never leaves a soaked
"newest" digest, so the candidate is the newest eligible digest that has
soaked, even when a newer one is still soaking.

`hours == 0` turns the cooldown off. Nothing is then "soaked" or
"soaking": the gate applies the newest digest seen.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from boxmunge.supply_chain.ledger import Entry, Seen
from boxmunge.supply_chain.settings import cooldown_problem

SOAK_TICK_SLACK = timedelta(hours=1)
# The longest gap between two consecutive nightly probes that still counts
# as "the probe before" (a daily timer, run a little late).
NEXT_PROBE = timedelta(hours=24) + SOAK_TICK_SLACK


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
    """Whether `seen`'s cooldown window has passed by `now` (eligible says
    whether it may then be applied)."""
    return now >= clears_at(seen, hours)


def _once(seen: Seen) -> bool:
    return seen.last_seen == seen.first_seen


def eligible(entry: Entry, seen: Seen, hours: int) -> bool:
    """Whether soaked `seen` stayed published (module docstring): seen at
    the end of its window, or a nightly mover's digest."""
    if seen.last_seen >= clears_at(seen, hours):
        return True
    before = [s for s in entry.seen if s.first_seen < seen.first_seen]
    previous = max(before, key=lambda s: s.first_seen, default=None)
    return (_once(seen) and previous is not None and _once(previous)
            and seen.first_seen - previous.last_seen <= NEXT_PROBE)


def candidates(entry: Entry) -> list[Seen]:
    """The seen digests a change could move to: first seen strictly after
    the approved one, and after the one whose apply last failed. A digest
    first seen at or before a failure is never offered again, so a tag that
    flaps between two digests cannot bring back the one that failed before
    the other did."""
    since = []
    if entry.approved is not None:
        approved = entry.approved
        since.append(next((s.first_seen for s in entry.seen if s.digest == approved.digest),
                          approved.at))
    failed = next((s.first_seen for s in entry.seen if s.digest == entry.last_failed), None)
    if failed is not None:
        since.append(failed)
    floor = max(since, default=None)
    return [s for s in entry.seen if s.digest != entry.last_failed
            and (floor is None or s.first_seen > floor)]


def is_candidate(entry: Entry, digest: str) -> bool:
    """Whether a change may move `entry` to `digest` (candidates)."""
    return any(s.digest == digest for s in candidates(entry))


def newest_soaked(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The most recently first-seen candidate that has soaked and is
    eligible; None when none has, or when the cooldown is off (`hours == 0`)."""
    if _hours(hours) == 0:
        return None
    done = [s for s in candidates(entry) if soaked(s, now, hours) and eligible(entry, s, hours)]
    return max(done, key=lambda s: s.first_seen, default=None)


def moved_on(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The newest candidate that soaked but is not eligible (its tag
    stopped naming it before the box saw it through its window), newer
    than every eligible one; None when there is none or the cooldown is off."""
    if _hours(hours) == 0:
        return None
    done = [s for s in candidates(entry) if soaked(s, now, hours)]
    newest = max(done, key=lambda s: s.first_seen, default=None)
    return None if newest is None or eligible(entry, newest, hours) else newest


def soaking(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The newest candidate still waiting out the cooldown; None when there
    is none, or when the cooldown is off."""
    if _hours(hours) == 0:
        return None
    waiting = [s for s in candidates(entry) if not soaked(s, now, hours)]
    return max(waiting, key=lambda s: s.first_seen, default=None)
