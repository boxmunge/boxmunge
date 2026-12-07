# SPDX-License-Identifier: Apache-2.0
"""Rebuilding the installed release when an approved base moves upstream.

A build service's tracked `FROM` bases (ledger.tracked_base) are probed
nightly like registry services (gate.plan_bases). A base whose new digest
waited out the cooldown (or is verified, or the cooldown is off) moves:
the installed release is built again on it, through the full deploy path
(commands/rebuild_bases.rebuild_installed_locked), never a re-resolved git
ref. Under a pin or the manual update stance (supply_chain.stance) the
build service's base is pending instead.

One build resolves each `FROM` ref once (release_digests), so a ref moves
only when every build service that tracks it moves to the same digest; a
service that holds it back (held, still soaking) keeps it for all, and a
note says so.

This module is the pure part: which bases move (moved_bases), the digest
the rebuild builds each tracked ref on (answers), what the ledger records
after it (record_rebuilt, record_failed) and the nightly digest's lines
(base_lines). Nothing here runs Docker or writes state.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime

from boxmunge.supply_chain.gate import Step, StepKind
from boxmunge.supply_chain.ledger import How, Ledger, approve, fail, tracked_base
from boxmunge.supply_chain.refs import base_label
from boxmunge.supply_chain.timestamps import to_z

# service -> {FROM ref -> digest}
Bases = Mapping[str, Mapping[str, str]]


@dataclass(frozen=True)
class BaseMoves:
    """The bases the rebuild moves (`digests`, and the `hows` it approves
    them by), and why any APPLY step does not move (`held`)."""

    digests: dict[str, dict[str, str]]
    hows: dict[str, dict[str, How]]
    held: tuple[str, ...]


def _short(digest: str | None) -> str:
    return (digest or "?").removeprefix("sha256:")[:12]


def moved_bases(steps: Iterable[Step]) -> BaseMoves:
    """The APPLY steps of plan_bases, grouped by service, less each ref
    another service tracking it does not move to the same digest."""
    steps = [s for s in steps if s.base is not None]
    by_ref: dict[str, list[Step]] = {}
    for step in steps:
        by_ref.setdefault(str(step.base), []).append(step)
    digests: dict[str, dict[str, str]] = {}
    hows: dict[str, dict[str, How]] = {}
    held: list[str] = []
    for ref, group in sorted(by_ref.items()):
        moving = [s for s in group if s.kind is StepKind.APPLY]
        if not moving:
            continue
        targets = {s.digest for s in moving}
        if len(moving) != len(group) or len(targets) != 1:
            staying = sorted(f"{s.service} ({s.kind.value})" for s in group
                             if s.kind is not StepKind.APPLY or s.digest != moving[0].digest)
            held.append(f"{base_label(ref)} is not rebuilt: one build resolves it once, and "
                        f"{', '.join(staying)} does not move to {_short(moving[0].digest)}")
            continue
        for step in moving:
            assert step.digest is not None and step.how is not None
            digests.setdefault(step.service, {})[ref] = step.digest
            hows.setdefault(step.service, {})[ref] = step.how
    return BaseMoves(digests, hows, tuple(held))


def answers(ledger: Ledger, moves: Bases) -> dict[str, str]:
    """{FROM ref: digest} the rebuild builds on: each tracked base at its
    move in `moves`, else at its approved digest. Raises ValueError for a
    move of a base the ledger does not track, or a ref two services would
    build on different digests (one build resolves it once)."""
    for service, refs in moves.items():
        for ref in refs:
            if not tracked_base(ledger, service, ref):
                raise ValueError(f"service {service}: {base_label(ref)} is not a base the "
                                 f"supply-chain ledger tracks, so no rebuild moves it")
    out: dict[str, str] = {}
    for service, refs in sorted(ledger.bases.items()):
        for ref, entry in sorted(refs.items()):
            if not tracked_base(ledger, service, ref):
                continue
            assert entry.approved is not None
            digest = moves.get(service, {}).get(ref, entry.approved.digest)
            if out.setdefault(ref, digest) != digest:
                raise ValueError(f"{base_label(ref)} would be built on {out[ref]} and on {digest} "
                                 f"(service {service}); one build resolves it once")
    return out


def record_rebuilt(ledger: Ledger, moves: Bases, hows: Mapping[str, Mapping[str, How]],
                   now: datetime) -> tuple[Ledger, tuple[str, ...]]:
    """After a rebuild that succeeded: each moved base the release built on
    (the switch approved it, `how=deploy`) approved by its `hows` instead,
    as the unattended change it was. Returns the ledger and the bases the
    release did not build on (recorded failed: not offered again)."""
    bases = {s: dict(refs) for s, refs in ledger.bases.items()}
    missed: list[str] = []
    for service, refs in sorted(moves.items()):
        for ref, digest in sorted(refs.items()):
            entry = bases.get(service, {}).get(ref)
            if entry is None:
                missed.append(f"{service} {base_label(ref)}")
                continue
            if entry.approved is None or entry.approved.digest != digest:
                bases[service][ref] = fail(entry, digest)
                missed.append(f"{service} {base_label(ref)}")
                continue
            bases[service][ref] = approve(entry, digest, hows[service][ref], now, None)
    return replace(ledger, bases=bases), tuple(missed)


def record_failed(ledger: Ledger, moves: Bases) -> Ledger:
    """After a rebuild that failed: each moved digest is not offered again.
    The approval stays what the deploy path left (the digest before, when
    it stopped before the start)."""
    bases = {s: dict(refs) for s, refs in ledger.bases.items()}
    for service, refs in moves.items():
        for ref, digest in refs.items():
            entry = bases.get(service, {}).get(ref)
            if entry is not None:
                bases[service][ref] = fail(entry, digest)
    return replace(ledger, bases=bases)


def base_lines(steps: Iterable[Step]) -> list[str]:
    """The nightly digest's lines for the bases that are soaking, pending
    behind a pin or the manual update stance (with which), or whose probe
    failed (a rebuild's own lines say what moved)."""
    lines: list[str] = []
    for step in steps:
        where = f"{step.service} {base_label(str(step.base))}"
        if step.kind is StepKind.SOAKING:
            assert step.clears_at is not None
            lines.append(f"{where}: newer base image {_short(step.digest)} is soaking, "
                         f"rebuilt after {to_z(step.clears_at)}")
        elif step.kind is StepKind.PENDING:
            assert step.held is not None
            lines.append(f"{where}: newer base image {_short(step.digest)} not rebuilt "
                         f"until approved ({step.held})")
        elif step.kind is StepKind.PROBE_FAILED:
            lines.append(f"{where}: could not check, nothing rebuilt: {step.detail}")
    return lines


def moved_text(moves: Bases, hows: Mapping[str, Mapping[str, How]] | None = None) -> str:
    """`web FROM python:3.13 at 1a2b3c4d5e6f (cooldown); ...`."""
    return "; ".join(
        f"{service} {base_label(ref)} at {_short(digest)}"
        + (f" ({hows[service][ref]})" if hows is not None else "")
        for service, refs in sorted(moves.items()) for ref, digest in sorted(refs.items()))
