# SPDX-License-Identifier: Apache-2.0
"""Protection tiers: what protects each service from a bad image change.

A tier is derived, never configured. The vocabulary is closed and stable:

- `built`: the box builds the image (a build service, or one autofix
  patched). Not a problem; each base it is built from shows its own tier.
- `untrusted`: nothing protects the next change. Unresolved digest drift,
  a service not yet identified (no approved digest), a digest approved by
  an operator's `skip_cooldown` or `accept_drift`, or, for a service the
  cooldown governs, the cooldown turned off (`cooldown_hours: 0`).
- `pinned`: the digest changes only by a decision. The compose file names
  the digest, the service is held (supply_chain.stance: a pin, or the
  manual update stance, and `why` says which), or
  container updates are off for the target. The cooldown does not govern
  these, so `cooldown_hours: 0` leaves them pinned.
- `verified`: the approved digest passed the publisher's signature check.
- `cooldown`: a new digest waits out the first-seen cooldown before the
  nightly applies it.

The rules are tried in that order (verified before the cooldown-off rule:
a verified digest skips the cooldown anyway). A floating tag (`:latest`,
`:edge`, no tag) is flagged, not a tier of its own: the digest identity
and the cooldown protect it like any other tag.

`soak` says where the next change stands: `soaked` when a newer digest has
waited out the cooldown and the next container-update applies it,
`soaking` while one is still waiting (`clears_at` is when it may apply),
`pending` when a held service has a soaked digest waiting for `supply-chain
approve` (a held service's digest still in its cooldown is `soaking`: approve
does not take it either), else `none`. A soaked digest is shown before a newer one still
soaking: it is what the next container-update applies.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Literal, get_args

from boxmunge.supply_chain.cooldown import (
    candidates, clears_at, moved_on, newest_soaked, soaking,
)
from boxmunge.supply_chain.ledger import Entry
from boxmunge.supply_chain.refs import base_image, parse_image_ref
from boxmunge.supply_chain.timestamps import utc_aware


class Tier(Enum):
    VERIFIED = "verified"
    PINNED = "pinned"
    COOLDOWN = "cooldown"
    BUILT = "built"
    UNTRUSTED = "untrusted"


Soak = Literal["none", "soaking", "soaked", "pending", "moved_on"]
SOAKS: tuple[str, ...] = get_args(Soak)

NOT_IDENTIFIED = ("not yet identified: the ledger has no record of it; the next deploy or "
                  "container-update records its digest")


@dataclass(frozen=True)
class ServiceTier:
    service: str
    tier: Tier
    why: str
    soak: Soak
    clears_at: datetime | None
    floating_tag: bool
    base_tiers: Mapping[str, Tier]


_OPERATOR_HOWS = {
    "skip_cooldown": "the operator skipped the cooldown for the approved digest",
    "accept_drift": "the operator accepted a digest drift as the approved digest",
}


def derive(service: str, entry: Entry | None, *, build: bool, patched: bool, hours: int,
           held: str | None, updates_enabled: bool, drift: bool, now: datetime,
           bases: Mapping[str, Entry | None], bases_recorded: bool = True) -> ServiceTier:
    """The tier of `service`, from its ledger `entry` (None when the ledger
    has none). A built service (`build` or `patched`) is given the ledger
    entries of what it is built from in `bases`, keyed by ref: a build
    service's `FROM` bases, or a patched service's registry image. A base
    the ledger has no record of is None, and is untrusted. `held` is why
    the service is held (stance.Held.why), None when it is not; a built
    service's bases are held with it. `bases_recorded` is False for a build
    the ledger has no record of yet (a box upgraded in place, before the
    project's next deploy): it is built, and `why` says its bases are not
    shown until then."""
    utc_aware(now, "now")
    if build or patched:
        flags = dict(hours=hours, held=held, updates_enabled=updates_enabled, now=now)
        base_tiers = {ref: derive(service, base, build=False, patched=False, drift=False,
                                  bases={}, **flags).tier
                      for ref, base in sorted(bases.items())}
        why = ("built on this box from its Dockerfile" if build
               else "autofix patched the image on this box")
        if not bases_recorded:
            why += "; its bases are recorded at its next deploy"
        return ServiceTier(service, Tier.BUILT, why, "none", None,
                           any(parse_image_ref(base_image(ref)).floating for ref in bases), base_tiers)
    tier, why = _tier(entry, hours=hours, held=held, updates_enabled=updates_enabled,
                      drift=drift)
    soak, when = _soak(entry, tier, hours, now)
    return ServiceTier(service, tier, why, soak, when,
                       entry is not None and parse_image_ref(entry.ref).floating, {})


def _tier(entry: Entry | None, *, hours: int, held: str | None, updates_enabled: bool,
          drift: bool) -> tuple[Tier, str]:
    if drift:
        return Tier.UNTRUSTED, ("digest drift: a container of this service (running or "
                                "stopped) is on another image than the approved digest")
    if entry is None:
        return Tier.UNTRUSTED, NOT_IDENTIFIED
    if entry.approved is None:
        return Tier.UNTRUSTED, (f"not yet identified: the image has no registry digest for "
                                f"{entry.repository}; the next container-update identifies it")
    how = entry.approved.how
    if how in _OPERATOR_HOWS:
        return Tier.UNTRUSTED, _OPERATOR_HOWS[how]
    if how == "compose":
        return Tier.PINNED, "the compose file names the digest"
    if held is not None:
        return Tier.PINNED, f"{held}: a new digest waits for supply-chain approve"
    if not updates_enabled:
        return Tier.PINNED, "container updates are off for it (container_updates.enabled)"
    verified = entry.verified
    if verified is not None and verified.digest == entry.approved.digest:
        trust = ("the shipped baseline" if verified.decision_id is None else
                 f"{verified.source} trust {verified.decision_id}")
        return Tier.VERIFIED, (f"the approved digest is signed by {verified.publisher} "
                               f"({trust})")
    if hours == 0:
        return Tier.UNTRUSTED, "the cooldown is off (security.cooldown_hours: 0)"
    return Tier.COOLDOWN, f"a new digest waits {hours}h after this box first sees it"


def _soak(entry: Entry | None, tier: Tier, hours: int,
          now: datetime) -> tuple[Soak, datetime | None]:
    if entry is None or entry.approved is None:
        return "none", None
    if hours == 0:   # the gate's pick with the cooldown off: the newest candidate
        return ("pending", None) if tier is Tier.PINNED and candidates(entry) else ("none", None)
    waiting = soaking(entry, now, hours)
    # What the tag names now: the digest the last probe saw.
    named = max(entry.seen, key=lambda s: s.last_seen).digest if entry.seen else None
    done = newest_soaked(entry, now, hours)
    if done is not None and done.digest == named:
        # A held service's soaked digest is what approve applies (gate.pick_digest).
        return ("pending", None) if tier is Tier.PINNED else ("soaked", clears_at(done, hours))
    if waiting is not None and waiting.digest == named:
        return "soaking", clears_at(waiting, hours)
    if moved_on(entry, now, hours, named) is not None:
        return "moved_on", None
    if waiting is not None:
        return "soaking", clears_at(waiting, hours)
    return "none", None
