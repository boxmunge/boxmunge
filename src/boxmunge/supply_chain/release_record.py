# SPDX-License-Identifier: Apache-2.0
"""A release's digests on disk: what it ran, for whatever runs it again.

Stage writes the digests staging ran into the slot (staged_release
`image-digests.json`), and promote runs and approves exactly those: it
never resolves again, so a tag that moved between the stage and the
promote changes nothing. Every switch records its release's digests in
the deploy state (`digests`). The entry the next switch pushes to the
history holds what the replaced release was running when it was
replaced (as_running: the ledger's approvals then, the nightly gate's
included), so a rollback restores the digests its target ran, not what
a shared tag names now.

The document is ReleaseDigests field for field. Every field is required;
a document missing one, or with one out of shape, is corrupt (ValueError,
which the readers raise as StateError naming the file).
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from dataclasses import replace

from boxmunge.supply_chain.ledger import Ledger, Untracked
from boxmunge.supply_chain.refs import DIGEST_RE
from boxmunge.supply_chain.release_digests import ReleaseDigests

RELEASE_DIGESTS_VERSION = 1
_FIELDS = {"version", "images", "bases", "written", "untracked", "unpinned", "local"}


def digests_doc(rd: ReleaseDigests) -> dict[str, Any]:
    """`rd` as its JSON document."""
    return {
        "version": RELEASE_DIGESTS_VERSION,
        "images": {s: {"ref": rd.refs[s], "repository": r, "digest": d,
                       "image_id": rd.image_ids[s]}
                   for s, (r, d) in sorted(rd.images.items())},
        "bases": {s: {ref: {"repository": r, "digest": d}
                      for ref, (r, d) in sorted(refs.items())}
                  for s, refs in sorted(rd.bases.items())},
        "written": sorted([s, ref] for s, ref in rd.written),
        "untracked": {s: [{"from": u.from_ref, "why": u.why} for u in items]
                      for s, items in sorted(rd.untracked.items())},
        "unpinned": sorted([s, ref] for s, ref in rd.unpinned),
        "local": sorted([s, ref] for s, ref in rd.local),
    }


def parse_digests(doc: object) -> ReleaseDigests:
    """The ReleaseDigests a document records; ValueError naming the field
    for anything out of shape."""
    doc = _exact(doc, _FIELDS, "the record")
    if type(doc["version"]) is not int or doc["version"] != RELEASE_DIGESTS_VERSION:
        raise ValueError(f"version {doc['version']!r}, expected {RELEASE_DIGESTS_VERSION}")
    images = {s: _exact(e, {"ref", "repository", "digest", "image_id"}, f"images.{s}")
              for s, e in _mapping(doc["images"], "images").items()}
    for s, e in images.items():
        _string(e["ref"], f"images.{s}.ref")
        _string(e["repository"], f"images.{s}.repository")
        _digest(e["digest"], f"images.{s}.digest")
        _digest(e["image_id"], f"images.{s}.image_id")
    bases: dict[str, dict[str, tuple[str, str]]] = {}
    for s, refs in _mapping(doc["bases"], "bases").items():
        bases[s] = {}
        for ref, e in _mapping(refs, f"bases.{s}").items():
            e = _exact(e, {"repository", "digest"}, f"bases.{s}.{ref}")
            _string(e["repository"], f"bases.{s}.{ref}.repository")
            _digest(e["digest"], f"bases.{s}.{ref}.digest")
            bases[s][ref] = (e["repository"], e["digest"])
    untracked = {s: tuple(Untracked(_string(u["from"], f"untracked.{s}.from"),
                                    _string(u["why"], f"untracked.{s}.why"))
                          for u in (_exact(i, {"from", "why"}, f"untracked.{s}")
                                    for i in _list(items, f"untracked.{s}")))
                 for s, items in _mapping(doc["untracked"], "untracked").items()}
    return ReleaseDigests(
        images={s: (e["repository"], e["digest"]) for s, e in images.items()},
        bases=bases,
        refs={s: e["ref"] for s, e in images.items()},
        image_ids={s: e["image_id"] for s, e in images.items()},
        written=frozenset(_pairs(doc["written"], "written", optional_ref=True)),
        untracked=untracked,
        unpinned=frozenset(_pairs(doc["unpinned"], "unpinned")),
        local=frozenset(_pairs(doc["local"], "local")))


def history_digests(state: Mapping[str, Any], ref: str) -> ReleaseDigests | None:
    """The digests the deploy state records for release `ref`: the current
    release's when it is `ref`, else the newest history entry naming it.
    None when that entry records none (a switch before boxmunge recorded
    them, or one whose replaced release was not the recorded current one)
    or no entry names `ref`. ValueError for a recorded document out of
    shape."""
    if state.get("current_ref") == ref:
        return _recorded(state.get("digests"))
    for entry in state.get("history", []):
        if isinstance(entry, Mapping) and entry.get("ref") == ref:
            return _recorded(entry.get("digests"))
    return None


def as_running(rd: ReleaseDigests, ledger: Ledger) -> ReleaseDigests:
    """`rd`, the digests a release was switched to, with what it runs now:
    the `ledger`'s approval of each of its services and bases (an
    unattended change since the switch moves them). ValueError when the
    ledger does not approve one of them under the same repository: the
    ledger is not this release's. An image pin (autofix) running on top
    of an approval is not captured: the approval is."""
    running, missing = _with_ledger(rd, ledger)
    if missing:
        raise ValueError(f"the supply-chain ledger of {ledger.target} approves no digest for "
                         f"{'; '.join(missing)}, which the running release runs")
    return running


def was_running(rd: ReleaseDigests, ledger: Ledger | None) -> tuple[ReleaseDigests, list[str]]:
    """as_running for the history push after a switch, which must never
    fail: each service or base the `ledger` (None: unreadable) does not
    approve keeps its switch-time digest from `rd`. Returns the digests and
    one line per digest kept that way, for a WARNING."""
    if ledger is None:
        return rd, ["every service and base (the ledger cannot be read)"] if (
            rd.images or rd.bases) else []
    return _with_ledger(rd, ledger)


def _with_ledger(rd: ReleaseDigests, ledger: Ledger) -> tuple[ReleaseDigests, list[str]]:
    """`rd` moved to the ledger's approvals, and what the ledger does not
    approve under the same repository (kept at its digest in `rd`)."""
    images, ids, missing = dict(rd.images), dict(rd.image_ids), []
    for service, (repository, _digest) in rd.images.items():
        entry = ledger.services.get(service)
        if entry is None or entry.approved is None or entry.repository != repository:
            missing.append(f"service {service} ({repository})")
            continue
        images[service] = (repository, entry.approved.digest)
        ids[service] = entry.image_id or rd.image_ids[service]
    bases = {service: dict(refs) for service, refs in rd.bases.items()}
    for service, refs in rd.bases.items():
        for ref, (repository, _digest) in refs.items():
            entry = ledger.bases.get(service, {}).get(ref)
            if entry is None or entry.approved is None or entry.repository != repository:
                missing.append(f"base {ref} of service {service} ({repository})")
                continue
            bases[service][ref] = (repository, entry.approved.digest)
    return replace(rd, images=images, bases=bases, image_ids=ids), missing


def _recorded(doc: object) -> ReleaseDigests | None:
    return None if doc is None else parse_digests(doc)


def _exact(doc: object, fields: set[str], what: str) -> dict[str, Any]:
    if not isinstance(doc, dict) or set(doc) != fields:
        raise ValueError(f"{what} must be exactly {sorted(fields)}, got {doc!r}")
    return doc


def _mapping(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    return value


def _list(value: object, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a list")
    return value


def _string(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{what} {value!r} is not a non-empty string")
    return value


def _digest(value: object, what: str) -> None:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise ValueError(f"{what} {value!r} is not sha256:<64 hex>")


def _pairs(value: object, what: str, *, optional_ref: bool = False,
           ) -> list[tuple[str, str | None]]:
    pairs = []
    for item in _list(value, what):
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError(f"{what} entries must be [service, FROM ref], got {item!r}")
        service, ref = item
        _string(service, f"{what} service")
        if not (optional_ref and ref is None):
            _string(ref, f"{what} FROM ref of {service}")
        pairs.append((service, ref))
    return pairs
