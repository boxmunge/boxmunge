# SPDX-License-Identifier: Apache-2.0
"""Journal copies: reading one, and the retention rule (contract v2 §6.18).

A journal is append-only and hash-chained, so a newer export holds every
older one as a prefix. For each journal boxmunge keeps:
1. the latest copy, replaced only by a copy that extends it (holds the old
   copy's last line, same seq and hash). A copy that doesn't is kept beside
   it, nothing is replaced, and the realm gets an error: the journal was
   truncated or changed on the box;
2. after a re-anchor (the new journal's first line is `journal.started`
   naming the old copy's last seq and hash), the last copy taken before it,
   for as long as any snapshot taken before the re-anchor is kept;
3. nothing else.
"""
from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass

from boxmunge.identity import contract_schema as cs

ZERO_HASH = "0" * 64
_HEX64 = re.compile(r"[0-9a-f]{64}")


class JournalCopyError(Exception):
    """A collected journal copy isn't a journal: the identity service wrote something else."""


@dataclass(frozen=True)
class Parsed:
    hashes: dict[int, str]          # seq -> hash, for every line
    last_seq: int
    last_hash: str
    first: dict | None              # {event, superseded_last_seq, superseded_last_hash}
    realm_ids: frozenset[str]       # every realm a line names


def parse(data: bytes, what: str) -> Parsed:
    """The lines of a journal copy; any line that isn't a chained journal line raises."""
    hashes: dict[int, str] = {}
    first = None
    previous = None
    realm_ids = set()
    for number, raw in enumerate(data.splitlines(), start=1):
        try:
            line = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise JournalCopyError(f"{what} line {number} is not JSON") from None
        seq, digest, event = (line.get(k) if isinstance(line, dict) else None for k in ("seq", "hash", "event"))
        if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(digest, str) \
                or not _HEX64.fullmatch(digest) or not isinstance(event, str):
            raise JournalCopyError(f"{what} line {number} has no seq, hash and event")
        if previous is not None and seq != previous + 1:
            raise JournalCopyError(f"{what} line {number} has seq {seq} after {previous}")
        if first is None:
            subject = line.get("subject") if isinstance(line.get("subject"), dict) else {}
            if event == "journal.started":   # the one subject boxmunge reads (contract §9.5)
                bad = cs.validate_def(subject, "journal.defs.json", "subject_journal_started")
                if bad:
                    raise JournalCopyError(f"{what} line {number} is a journal.started whose subject "
                                           f"{bad[0].pointer or '/'} {bad[0].message}")
            first = {"event": event, "superseded_last_seq": subject.get("superseded_last_seq"),
                     "superseded_last_hash": subject.get("superseded_last_hash")}
        hashes[seq] = digest
        if isinstance(line.get("realm_id"), str):
            realm_ids.add(line["realm_id"])
        previous = seq
    if previous is None:
        return Parsed({}, 0, ZERO_HASH, None, frozenset())
    return Parsed(hashes, previous, hashes[previous], first, frozenset(realm_ids))


class Verdict(enum.Enum):
    FIRST = "first"          # no earlier copy of this journal
    EXTENDS = "extends"      # replaces the latest copy
    REANCHOR = "reanchor"    # a new journal after a gap; the old copy is kept (rule 2)
    BROKEN = "broken"        # truncated or changed on the box: keep both, raise an error


def judge(latest: dict | None, new: Parsed) -> Verdict:
    """How `new` relates to the latest kept copy's record (`last_seq`, `last_hash`)."""
    if latest is None:
        return Verdict.FIRST
    if latest["last_seq"] == 0 or new.hashes.get(latest["last_seq"]) == latest["last_hash"]:
        return Verdict.EXTENDS
    first = new.first or {}
    if first.get("event") == "journal.started" and first.get("superseded_last_seq") == latest["last_seq"] \
            and first.get("superseded_last_hash") == latest["last_hash"]:
        return Verdict.REANCHOR
    return Verdict.BROKEN


def broken_message(realm: str, latest: dict) -> str:
    return (f"The identity journal of realm {realm} no longer holds entry {latest['last_seq']}, where the "
            f"last kept copy ends: it was truncated or changed on this box. Both copies are kept and nothing "
            f"was replaced. Treat it as a security event: compare the copies, and restore the realm from a "
            f"snapshot with the off-box journal if entries are missing.")


def prunable_pre_anchor(records: list[dict], snapshot_times: list[str]) -> list[dict]:
    """Rule 2: pre-anchor copies no kept snapshot predates any longer."""
    return [r for r in records if r["role"] == "pre_anchor"
            and not any(t < r["anchor_at"] for t in snapshot_times)]
