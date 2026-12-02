# SPDX-License-Identifier: Apache-2.0
"""The first-seen cooldown: how long a new digest waits before an
unattended change may apply it.

The clock is when this box first saw the tag name the digest (ledger
`seen`), not when the publisher says it was built. A digest is soaked once
`first_seen + hours - SOAK_TICK_SLACK` has passed (clears_at): the slack
lets the nightly tick that saw it come round again a few minutes early and
still apply it, rather than wait another day.

A soaked digest is applied only when the box saw the tag still name it at
or after its clears_at (eligible: its `last_seen`, which every probe that
sees the tag name it moves forward). So a tag pointed at a digest only
around one probe (or served so to this box alone), then moved on, applies
nothing. Nor does a tag that names a new digest on every nightly probe:
none of its digests is seen through its cooldown. That is never silent:
the gate's step carries moved_on_text as its warning, once per digest
(the run after its window ended, and not when the tag is back on the
approved digest) (the nightly push
shows it) and the tier's
soak is `moved_on`, with the remedies: trust the publisher's signature (a
verified digest applies the night it is seen), pin and approve, or follow
a less volatile tag.

Only digests first seen after the approved one are candidates: the box
never moves back to a digest older than the one it runs (an approved
digest missing from `seen` dates from when it was approved). Nor to one
first seen at or before the digest whose apply last failed.

The candidate is the newest eligible digest that has soaked, even when a
newer one is still soaking. It applies only while the tag still names it
(`named`): a digest the tag has since left is withdrawn, however
long it soaked, and nothing applies it when a hold or block lifts.

`hours == 0` turns the cooldown off. Nothing is then "soaked" or
"soaking": the gate applies the newest digest seen.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from boxmunge.supply_chain.ledger import Entry, Seen
from boxmunge.supply_chain.settings import cooldown_problem

SOAK_TICK_SLACK = timedelta(hours=1)
# A moved-on digest is told by the one nightly run after its window ended.
MOVED_ON_TOLD = timedelta(hours=24) + SOAK_TICK_SLACK
MOVED_ON_REMEDY = ("to take this tag's digests: trust the publisher's signature (supply-chain "
                   "trust), pin the service and approve a digest, or follow a less volatile "
                   "tag")


def moved_on_text(seen: Seen) -> str:
    """What the operator is told of a digest the tag stopped naming before
    its cooldown ended (moved_on)."""
    return (f"the tag moved on before {seen.digest} finished its cooldown; nothing "
            f"applied ({MOVED_ON_REMEDY})")


def withdrawn_text(seen: Seen) -> str:
    """What the operator is told of a digest that cleared its cooldown but
    that the tag no longer names (withdrawn)."""
    return (f"the tag no longer names {seen.digest}, which cleared its cooldown; it is "
            f"not applied, and a digest it names now waits out its own cooldown")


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


def eligible(seen: Seen, hours: int) -> bool:
    """Whether soaked `seen` stayed published: the tag still named it at
    or after its clears_at (module docstring)."""
    return seen.last_seen >= clears_at(seen, hours)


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
    done = [s for s in candidates(entry) if soaked(s, now, hours) and eligible(s, hours)]
    return max(done, key=lambda s: s.first_seen, default=None)


def named_now(entry: Entry) -> str | None:
    """The digest the tag named at the last probe (the newest last_seen)."""
    return max(entry.seen, key=lambda s: s.last_seen).digest if entry.seen else None


def left_text(seen: Seen) -> str:
    """Why a soaked digest is not applied: its tag has moved off it."""
    return (f"{seen.digest} cleared the cooldown but its tag no longer names it, so it "
            f"is not applied")


def withdrawn(entry: Entry, now: datetime, hours: int, named: str) -> Seen | None:
    """The newest soaked, eligible candidate the tag no longer names
    (`named` is the digest it names now), None when there is none, when the
    tag names the approved digest, or when the cooldown is off."""
    if _hours(hours) == 0 or (entry.approved is not None and named == entry.approved.digest):
        return None
    done = newest_soaked(entry, now, hours)
    return done if done is not None and done.digest != named else None


def moved_on(entry: Entry, now: datetime, hours: int, named: str | None) -> Seen | None:
    """The newest candidate that soaked but is not eligible (its tag
    stopped naming it before the box saw it through its window), newer
    than every eligible one, reported once: only while its window ended
    since the previous nightly run (within MOVED_ON_TOLD of `now`). None
    when there is none, when the tag names the approved digest now
    (`named`: a blip that came back), or when the cooldown is off."""
    if _hours(hours) == 0:
        return None
    if entry.approved is not None and named == entry.approved.digest:
        return None
    done = [s for s in candidates(entry) if soaked(s, now, hours)]
    newest = max(done, key=lambda s: s.first_seen, default=None)
    if newest is None or eligible(newest, hours):
        return None
    return newest if clears_at(newest, hours) > now - MOVED_ON_TOLD else None


def soaking(entry: Entry, now: datetime, hours: int) -> Seen | None:
    """The newest candidate still waiting out the cooldown; None when there
    is none, or when the cooldown is off."""
    if _hours(hours) == 0:
        return None
    waiting = [s for s in candidates(entry) if not soaked(s, now, hours)]
    return max(waiting, key=lambda s: s.first_seen, default=None)
