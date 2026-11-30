# SPDX-License-Identifier: Apache-2.0
"""The per-target digest ledger: what the box approved and what it has seen.

`state/supply-chain/ledger/<target>.json` (target: a project, or `caddy`)
holds, for each registry service, the digest the box approved to run and
why (`approved`), the image ID it ran as (`image_id`), every digest a
probe has seen its tag name, with when this box first and last saw it
(`seen`: the cooldown's clock, supply_chain.cooldown), the digest whose apply last failed (`last_failed`, not
offered again) and the last publisher verification (`verified`: the
digest, the publisher, and the trust it rests on). Each build
service's `FROM` bases have the same record, keyed by the ref the
Dockerfile names, with no `image_id`. `untracked` lists, per build service,
each base its last release could not pin (`{"from", "why"}`): it is shown
untrusted, "base not tracked".

`approved: null` with `image_id` set is "not yet identified": the image
runs, but the box cannot say which registry digest it is.

A digest pruned from `seen` and observed again gets a fresh first-seen
time: its cooldown starts over, as for any digest the box does not know.

Writers go through update_ledger, which holds the target's ledger lock
(`paths.supply_chain_ledger_lock`) around the read, change and write. Lock
order: the project lock (taken by the caller), then a decision-write lock
(`paths.supply_chain_govern`, supply_chain.decisions), then the ledger
lock, innermost and held only for the one small file's update. The lock
is taken through supply_chain.locks.write_lock: a `change` that calls
update_ledger again (for any target whose lock this thread holds) raises
RuntimeError rather than hang.

Every field is required. A record missing one, or with one out of shape,
is corrupt (StateError naming the file), never defaulted. Root reads the
file through fs_nofollow: deploy owns it.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal, get_args

from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.state import StateError
from boxmunge.supply_chain.locks import write_lock
from boxmunge.supply_chain.refs import DIGEST_RE
from boxmunge.supply_chain.timestamps import parse_z, to_z, utc_aware

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

LEDGER_VERSION = 1
SEEN_KEPT = 8

How = Literal["deploy", "promote", "compose", "cooldown", "verified", "approve",
              "skip_cooldown", "accept_drift", "grandfather", "floor"]
HOWS: tuple[str, ...] = get_args(How)

_SERVICE_FIELDS = {"ref", "repository", "approved", "image_id", "seen", "last_failed",
                   "verified"}
_BASE_FIELDS = _SERVICE_FIELDS - {"ref", "image_id"}
_VERIFIED_FIELDS = {"digest", "publisher", "at", "source", "decision_id"}


def _digest(value: object, what: str) -> None:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise ValueError(f"{what} {value!r} is not sha256:<64 hex>")


@dataclass(frozen=True)
class Approval:
    digest: str
    how: How
    at: datetime

    def __post_init__(self) -> None:
        _digest(self.digest, "approved digest")
        if self.how not in HOWS:
            raise ValueError(f"approved how {self.how!r} is not one of {HOWS}")
        utc_aware(self.at, "approved at")


@dataclass(frozen=True)
class Seen:
    """A digest a probe saw the tag name: first at `first_seen`, most
    recently at `last_seen` (the same probe when it was seen once; omitted,
    it is `first_seen`)."""

    digest: str
    first_seen: datetime
    last_seen: datetime = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        _digest(self.digest, "seen digest")
        utc_aware(self.first_seen, "first_seen")
        if self.last_seen is None:
            object.__setattr__(self, "last_seen", self.first_seen)
        utc_aware(self.last_seen, "last_seen")
        if self.last_seen < self.first_seen:
            raise ValueError(f"seen {self.digest}: last_seen is before first_seen")


VerifiedBy = Literal["baseline", "host", "project"]
VERIFIED_BY: tuple[str, ...] = get_args(VerifiedBy)
_ULID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}")


@dataclass(frozen=True)
class Verification:
    """A publisher's signature on `digest` checked at `at`: which publisher
    (`publisher`, its name), where the box's trust in it comes from
    (`source`: the shipped baseline, a host trust or the project's own)
    and, for a trust, its decision id, so an untrust finds what rested on
    it."""

    digest: str
    publisher: str
    at: datetime
    source: VerifiedBy
    decision_id: str | None

    def __post_init__(self) -> None:
        _digest(self.digest, "verified digest")
        if not isinstance(self.publisher, str) or not self.publisher:
            raise ValueError(f"verified publisher {self.publisher!r} is not a name")
        utc_aware(self.at, "verified at")
        if self.source not in VERIFIED_BY:
            raise ValueError(f"verified source {self.source!r} is not one of {VERIFIED_BY}")
        if self.source == "baseline":
            if self.decision_id is not None:
                raise ValueError("a baseline publisher's verification has no decision id")
        elif not isinstance(self.decision_id, str) or not _ULID.fullmatch(self.decision_id):
            raise ValueError(f"a {self.source} trust's verification needs its decision id, "
                             f"got {self.decision_id!r}")


@dataclass(frozen=True)
class Entry:
    """One registry service, or one base of a build service."""

    ref: str
    repository: str
    approved: Approval | None
    image_id: str | None
    seen: tuple[Seen, ...]
    last_failed: str | None
    verified: Verification | None

    def __post_init__(self) -> None:
        for field in ("ref", "repository"):
            if not isinstance(getattr(self, field), str) or not getattr(self, field):
                raise ValueError(f"{field} {getattr(self, field)!r} is not a string")
        if self.approved is not None and not isinstance(self.approved, Approval):
            raise ValueError(f"approved {self.approved!r} is not an Approval")
        if self.verified is not None and not isinstance(self.verified, Verification):
            raise ValueError(f"verified {self.verified!r} is not a Verification")
        if self.image_id is not None:
            _digest(self.image_id, "image_id")
        if self.last_failed is not None:
            _digest(self.last_failed, "last_failed")
        if not isinstance(self.seen, tuple) or not all(isinstance(s, Seen) for s in self.seen):
            raise ValueError("seen must be a tuple of Seen")
        digests = [s.digest for s in self.seen]
        if len(set(digests)) != len(digests):
            raise ValueError(f"seen lists a digest twice: {digests}")


@dataclass(frozen=True)
class Untracked:
    """A base of a build service the box does not pin: `from_ref` as its
    FROM names it (expanded when it could be), and why."""

    from_ref: str
    why: str

    def __post_init__(self) -> None:
        for field in ("from_ref", "why"):
            if not isinstance(getattr(self, field), str) or not getattr(self, field):
                raise ValueError(f"untracked {field} {getattr(self, field)!r} is not text")


@dataclass(frozen=True)
class Ledger:
    """A target's entries. Treat the mappings as read-only: build a new
    Ledger to change one (update_ledger writes what `change` returns).
    `untracked`: per build service, the bases its last release could not
    pin (supply_chain.release_digests)."""

    target: str
    services: Mapping[str, Entry]
    bases: Mapping[str, Mapping[str, Entry]]
    untracked: Mapping[str, tuple[Untracked, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for service, items in self.untracked.items():
            _key(service, "untracked service")
            if not isinstance(items, tuple) or not all(isinstance(u, Untracked)
                                                       for u in items):
                raise ValueError(f"untracked of {service} must be a tuple of Untracked")
        _entries(self.services, "service")
        for service, refs in self.bases.items():
            _key(service, "base service")
            _entries(refs, f"base of {service}")
            for ref, entry in refs.items():
                if entry.ref != ref or entry.image_id is not None:
                    raise ValueError(f"base {ref!r} of {service} must have ref {ref!r} "
                                     f"and no image_id")


def _key(key: object, what: str) -> None:
    if not isinstance(key, str) or not key:
        raise ValueError(f"{what} name {key!r} is not a non-empty string")


def _entries(entries: Mapping[str, Entry], what: str) -> None:
    for key, entry in entries.items():
        _key(key, what)
        if not isinstance(entry, Entry):
            raise ValueError(f"{what} {key!r} is not an Entry")


def observe(entry: Entry, digest: str, now: datetime) -> Entry:
    """`entry` having seen its tag name `digest` at `now`. A digest already
    seen keeps its first-seen time, and `now` is its last-seen time; one
    pruned earlier is new again, and its cooldown starts over. Only the
    newest SEEN_KEPT are kept, oldest first, and the approved digest is
    never pruned."""
    if any(s.digest == digest for s in entry.seen):
        return replace(entry, seen=tuple(
            replace(s, last_seen=max(s.last_seen, now)) if s.digest == digest else s
            for s in entry.seen))
    seen = sorted((*entry.seen, Seen(digest, now, now)), key=lambda s: s.first_seen)
    kept = seen[-SEEN_KEPT:]
    approved = entry.approved.digest if entry.approved else None
    kept = [s for s in seen[:-SEEN_KEPT] if s.digest == approved] + kept
    return replace(entry, seen=tuple(kept))


def approve(entry: Entry, digest: str, how: How, now: datetime,
            image_id: str | None) -> Entry:
    """`entry` running `digest` (as `image_id`), approved by `how`. A new
    digest clears `last_failed`: the failure was of what came before."""
    moved = entry.approved is None or entry.approved.digest != digest
    return replace(entry, approved=Approval(digest, how, now), image_id=image_id,
                   last_failed=None if moved else entry.last_failed)


def fail(entry: Entry, digest: str) -> Entry:
    """`entry` after applying `digest` failed: it is not offered again."""
    return replace(entry, last_failed=digest)


def overlay_images(ledger: Ledger) -> dict[str, str]:
    """service -> `repository@digest`, for the approved services only. A
    service not yet identified is absent: it runs its tag."""
    return {service: f"{e.repository}@{e.approved.digest}"
            for service, e in ledger.services.items() if e.approved is not None}


def tracked_base(ledger: Ledger, service: str, ref: str) -> bool:
    """Whether base `ref` of build `service` is one the box pins outside a
    release switch: approved, not a digest the release writes itself
    (`how=compose`: a `FROM x@sha`, which needs no context, or the build's
    own additional context, which a pin would fetch from its registry) and
    not listed untracked (a base its last release took from the local
    image store keeps its entry, and a pin would fetch it from its
    registry instead). The nightly judges only these (gate.plan_bases)."""
    entry = ledger.bases.get(service, {}).get(ref)
    if entry is None or entry.approved is None or entry.approved.how == "compose":
        return False
    return all(u.from_ref != ref for u in ledger.untracked.get(service, ()))


def overlay_bases(ledger: Ledger) -> dict[str, dict[str, str]]:
    """build service -> {`FROM` ref -> `repository@digest`}, for the
    tracked bases only (tracked_base). Any other base is absent: the build
    resolves it as its release did (its tag, its own digest or context, or
    the local image store). A service with no tracked base is absent."""
    bases = {service: {ref: f"{e.repository}@{e.approved.digest}"
                       for ref, e in refs.items()
                       if e.approved is not None and tracked_base(ledger, service, ref)}
             for service, refs in ledger.bases.items()}
    return {service: refs for service, refs in bases.items() if refs}


def read_ledger(paths: BoxPaths, target: str) -> Ledger:
    """The target's ledger; an empty one when there is no file. Raises
    StateError, naming the file, for a record that cannot be read or used
    (a link or other non-regular file is refused, not followed)."""
    path = paths.supply_chain_ledger(target)
    try:
        text = read_text_nofollow_or_none(path)
    except (OSError, UnicodeDecodeError) as e:
        raise StateError(f"cannot read {path}: {e}") from e
    if text is None:
        return Ledger(target, {}, {})
    try:
        return _parse(json.loads(text), target)
    except (ValueError, TypeError, KeyError) as e:
        raise StateError(f"{path} is not a supply-chain ledger: {e}") from e


def update_ledger(paths: BoxPaths, target: str,
                  change: Callable[[Ledger], Ledger]) -> Ledger:
    """Apply `change` to the target's ledger under its ledger lock, write
    the result and return it. `change` must not take another lock: the
    ledger lock is innermost (taking it again raises RuntimeError)."""
    with write_lock(paths.supply_chain_ledger_lock(target)):
        ledger = change(read_ledger(paths, target))
        _write_ledger(paths, target, ledger)
    return ledger


def _write_ledger(paths: BoxPaths, target: str, ledger: Ledger) -> None:
    if ledger.target != target:
        raise ValueError(f"the ledger of {ledger.target} is not {target}'s")
    doc = {"version": LEDGER_VERSION, "target": target,
           "services": {s: _entry_doc(e, base=False) for s, e in ledger.services.items()},
           "bases": {s: {ref: _entry_doc(e, base=True) for ref, e in refs.items()}
                     for s, refs in ledger.bases.items()},
           "untracked": {s: [{"from": u.from_ref, "why": u.why} for u in items]
                         for s, items in ledger.untracked.items()}}
    atomic_write_text(paths.supply_chain_ledger(target), json.dumps(doc, indent=1) + "\n",
                      0o640, refuse_link=True)


def _entry_doc(entry: Entry, *, base: bool) -> dict[str, Any]:
    a, v = entry.approved, entry.verified
    doc: dict[str, Any] = {
        "ref": entry.ref, "repository": entry.repository,
        "approved": None if a is None else {"digest": a.digest, "how": a.how,
                                            "at": to_z(a.at)},
        "image_id": entry.image_id,
        "seen": [{"digest": s.digest, "first_seen": to_z(s.first_seen),
                  "last_seen": to_z(s.last_seen)} for s in entry.seen],
        "last_failed": entry.last_failed,
        "verified": None if v is None else {"digest": v.digest, "publisher": v.publisher,
                                            "at": to_z(v.at), "source": v.source,
                                            "decision_id": v.decision_id},
    }
    if base:
        if entry.image_id is not None:
            raise ValueError(f"base {entry.ref} has an image_id; only services have one")
        del doc["ref"], doc["image_id"]
    return doc


def _exact(doc: object, fields: set[str], what: str) -> dict[str, Any]:
    if not isinstance(doc, dict) or set(doc) != fields:
        raise ValueError(f"{what} must be exactly {sorted(fields)}, got {doc!r}")
    return doc


def _parse(doc: object, target: str) -> Ledger:
    doc = _exact(doc, {"version", "target", "services", "bases", "untracked"}, "the record")
    if type(doc["version"]) is not int or doc["version"] != LEDGER_VERSION:
        raise ValueError(f"version {doc['version']!r}, expected {LEDGER_VERSION}")
    if doc["target"] != target:
        raise ValueError(f"target {doc['target']!r}, expected {target!r}")
    services = _mapping(doc["services"], "services")
    bases = _mapping(doc["bases"], "bases")
    untracked = {s: _untracked(items, f"untracked.{s}")
                 for s, items in _mapping(doc["untracked"], "untracked").items()}
    return Ledger(
        target,
        {s: _parse_entry(e, None, f"services.{s}") for s, e in services.items()},
        {s: {ref: _parse_entry(e, ref, f"bases.{s}.{ref}")
             for ref, e in _mapping(refs, f"bases.{s}").items()}
         for s, refs in bases.items()},
        untracked)


def _untracked(items: object, where: str) -> tuple[Untracked, ...]:
    if not isinstance(items, list):
        raise ValueError(f"{where} must be a list")
    return tuple(Untracked(**{"from_ref": d["from"], "why": d["why"]})
                 for d in (_exact(i, {"from", "why"}, where) for i in items))


def _mapping(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    return value


def _parse_entry(doc: object, base_ref: str | None, where: str) -> Entry:
    doc = _exact(doc, _BASE_FIELDS if base_ref else _SERVICE_FIELDS, where)
    a, v = doc["approved"], doc["verified"]
    if not isinstance(doc["seen"], list):
        raise ValueError(f"{where}.seen must be a list")
    return Entry(
        ref=base_ref or doc["ref"], repository=doc["repository"],
        approved=None if a is None else Approval(
            **_times(_exact(a, {"digest", "how", "at"}, f"{where}.approved"), "at", where)),
        image_id=None if base_ref else doc["image_id"],
        seen=tuple(Seen(**_times(_times(_exact(s, {"digest", "first_seen", "last_seen"},
                                               f"{where}.seen"), "first_seen", where),
                                 "last_seen", where)) for s in doc["seen"]),
        last_failed=doc["last_failed"],
        verified=None if v is None else Verification(
            **_times(_exact(v, _VERIFIED_FIELDS, f"{where}.verified"), "at", where)))


def _times(doc: dict[str, Any], field: str, where: str) -> dict[str, Any]:
    return {**doc, field: parse_z(doc[field], f"{where}.{field}")}
