# SPDX-License-Identifier: Apache-2.0
"""Protection tiers: what protects each service from a bad image change.

A tier is derived, never configured. The vocabulary is closed and stable:

- `built`: the box builds the image (a build service, or one autofix
  patched). Not a problem; each base it is built from shows its own tier.
- `untrusted`: nothing protects the next change. Unresolved digest drift,
  a service not yet identified (no approved digest), a digest approved by
  an operator's `skip_cooldown` or `accept_drift`, or the cooldown turned
  off (`cooldown_hours: 0`).
- `pinned`: the digest changes only by a decision. The compose file names
  the digest, the service is held (a pin, or the manual stance), or
  container updates are off for the target.
- `verified`: the approved digest passed the publisher's signature check.
- `cooldown`: a new digest waits out the first-seen cooldown before the
  nightly applies it.

The rules are tried in that order. A floating tag (`:latest`, `:edge`, no
tag) is flagged, not a tier of its own: the digest identity and the
cooldown protect it like any other tag.

`soak` says where the next change stands: `soaking` while a newer digest
waits out the cooldown (`clears_at` is when it may apply; a time already
past means it has soaked and the next container-update applies it),
`pending` when a newer digest waits for a decision because the service is
pinned, else `none`. A soaked digest is shown before a newer one still
soaking: it is what the next container-update applies.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Literal

from boxmunge.supply_chain.cooldown import clears_at, newest_soaked, soaking
from boxmunge.supply_chain.ledger import Entry
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.timestamps import utc_aware


class Tier(Enum):
    VERIFIED = "verified"
    PINNED = "pinned"
    COOLDOWN = "cooldown"
    BUILT = "built"
    UNTRUSTED = "untrusted"


Soak = Literal["none", "soaking", "pending"]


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
           held: bool, updates_enabled: bool, drift: bool, now: datetime,
           bases: Mapping[str, Entry]) -> ServiceTier:
    """The tier of `service`, from its ledger `entry` (None when the ledger
    has none) and, for a build service, the ledger entries of its `bases`.
    A patched service's base is its own registry `entry`."""
    utc_aware(now, "now")
    flags = dict(patched=False, hours=hours, held=held, updates_enabled=updates_enabled,
                 drift=False, now=now)
    if build or patched:
        built_from = dict(bases) if build else ({} if entry is None else {entry.ref: entry})
        base_tiers = {ref: derive(service, base, build=False, bases={}, **flags).tier
                      for ref, base in sorted(built_from.items())}
        why = ("built on this box from its Dockerfile" if build
               else "autofix patched the image on this box")
        return ServiceTier(service, Tier.BUILT, why, "none", None,
                           any(_floating(e) for e in built_from.values()), base_tiers)
    tier, why = _tier(entry, hours=hours, held=held, updates_enabled=updates_enabled,
                      drift=drift)
    soak, when = _soak(entry, tier, hours, now)
    return ServiceTier(service, tier, why, soak, when,
                       entry is not None and _floating(entry), {})


def _tier(entry: Entry | None, *, hours: int, held: bool, updates_enabled: bool,
          drift: bool) -> tuple[Tier, str]:
    if drift:
        return Tier.UNTRUSTED, "digest drift: the image running is not the approved digest"
    if entry is None:
        return Tier.UNTRUSTED, ("not yet identified: the ledger has no record of it; the "
                                "next deploy or container-update records its digest")
    if entry.approved is None:
        return Tier.UNTRUSTED, (f"not yet identified: the image has no registry digest for "
                                f"{entry.repository}; the next container-update identifies it")
    how = entry.approved.how
    if how in _OPERATOR_HOWS:
        return Tier.UNTRUSTED, _OPERATOR_HOWS[how]
    if hours == 0:
        return Tier.UNTRUSTED, "the cooldown is off (security.cooldown_hours: 0)"
    if how == "compose":
        return Tier.PINNED, "the compose file names the digest"
    if held:
        return Tier.PINNED, "held: a new digest waits for supply-chain approve"
    if not updates_enabled:
        return Tier.PINNED, "container updates are off for it (container_updates.enabled)"
    verified = entry.verified
    if verified is not None and verified.digest == entry.approved.digest:
        return Tier.VERIFIED, f"the approved digest is signed by {verified.publisher}"
    return Tier.COOLDOWN, f"a new digest waits {hours}h after this box first sees it"


def _soak(entry: Entry | None, tier: Tier, hours: int,
          now: datetime) -> tuple[Soak, datetime | None]:
    if entry is None or entry.approved is None or hours == 0 or tier is Tier.VERIFIED:
        return "none", None
    waiting = soaking(entry, now, hours)
    done = newest_soaked(entry, now, hours)
    if tier is Tier.PINNED:
        return ("pending", None) if (waiting or done) else ("none", None)
    newest = done or waiting
    return ("soaking", clears_at(newest, hours)) if newest else ("none", None)


def _floating(entry: Entry) -> bool:
    return parse_image_ref(entry.ref).floating
