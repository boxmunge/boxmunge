# SPDX-License-Identifier: Apache-2.0
"""What the firewall drops are (root's tick): blocked ports and CrowdSec's bans by kind.

- ports: UFW logs the packets its rules and default deny block (`[UFW BLOCK]`,
  `[UFW LIMIT BLOCK]`), rate-limited by its logging level, so the lines are a
  sample, not every drop. `journalctl -k --since=-24h --grep=...` (the current
  boot's kernel log, bounded and time-limited) gives the last day's; each
  line's PROTO and DPT are counted. Addresses are never kept.
- bans: CrowdSec's active bans by scenario and origin (its own detections,
  the community blocklist, subscribed lists, manual), counted in its database
  opened read-only, as retention.crowdsec does: `cscli decisions list` would
  print every banned address of the community blocklist (thousands) to be
  counted.
"""
from __future__ import annotations

import re
import sqlite3
import time
from collections import Counter
from pathlib import Path
from typing import Any

from boxmunge import root_records
from boxmunge.traffic_shield import NO_CROWDSEC, UNEXPECTED, UNREADABLE
from boxmunge.traffic_shield.crowdsec import scenario_id

TOP_PORTS = 5
TOP_BANS = 8
JOURNAL_TIMEOUT = 20
JOURNAL_MAX_BYTES = 16 << 20
DB = Path("/var/lib/crowdsec/data/crowdsec.db")
DB_TIMEOUT = 10.0
MAX_GROUPS = 2000
JOURNAL_ARGS = ["-k", "--since=-24h", "--grep=\\[UFW (LIMIT )?BLOCK\\]", "-o", "cat", "--no-pager", "-q"]
_BLOCK = re.compile(r"\[UFW (?:LIMIT )?BLOCK\]")
_PROTO = re.compile(r"\bPROTO=([A-Za-z0-9]{1,12})\b")
_DPT = re.compile(r"\bDPT=([0-9]{1,5})\b")
ORIGINS = {"crowdsec": "crowdsec", "CAPI": "community", "lists": "lists", "cscli": "manual",
           "cscli-import": "manual", "console": "manual"}


def ports(text: str) -> dict[str, Any]:
    """The top blocked (proto, port) pairs in UFW's log lines: {top: [{proto,
    port, count}], logged: lines counted, unparsed: UFW lines without PROTO}.
    An odd line is counted as unparsed, never guessed at; the rest still count."""
    counts: Counter[tuple[str, int | None]] = Counter()
    unparsed = 0
    for line in text.splitlines():
        if not _BLOCK.search(line):
            continue
        proto = _PROTO.search(line)
        if proto is None:
            unparsed += 1
            continue
        port = _DPT.search(line)
        number = int(port.group(1)) if port else None
        counts[(proto.group(1).upper(), number if number is None or number <= 65535 else None)] += 1
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or 0))[:TOP_PORTS]
    return {"top": [{"proto": p, "port": n, "count": c} for (p, n), c in top],
            "logged": sum(counts.values()), "unparsed": unparsed}


def read_ports() -> dict[str, Any]:
    """The last day's blocked ports from the kernel log. Raises root_records.SourceError."""
    # --grep exits 1 when no line matches: a quiet day, not a failure.
    text = root_records.run("journalctl", JOURNAL_ARGS, timeout=JOURNAL_TIMEOUT, max_bytes=JOURNAL_MAX_BYTES,
                            empty_ok=(1,))
    return ports(text)


_BANS_SQL = """
SELECT scenario, origin, julianday(until) IS NULL, COUNT(*) FROM decisions
WHERE type = 'ban' AND NOT simulated AND (julianday(until) IS NULL OR julianday(until) > julianday('now'))
GROUP BY 1, 2, 3 LIMIT ?
"""


def bans(rows: list[tuple[Any, ...]]) -> dict[str, Any]:
    """{top: [{scenario, origin, count}], total} from (scenario, origin,
    until unreadable, count) rows. ValueError for an until SQLite cannot
    read (it would be left out of the count unseen) or another row shape."""
    counts: Counter[tuple[str, str]] = Counter()
    for row in rows:
        if len(row) != 4 or not root_records.count(row[3]):
            raise ValueError("a row is not (scenario, origin, bad until, count)")
        scenario, origin, bad, n = row
        if bad:
            raise ValueError(f"{n} ban(s) whose end time SQLite cannot read")
        key = scenario_id(scenario) if isinstance(scenario, str) else "other"
        counts[(key, ORIGINS.get(origin, "other") if isinstance(origin, str) else "other")] += n
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_BANS]
    return {"top": [{"scenario": s, "origin": o, "count": c} for (s, o), c in top],
            "total": sum(counts.values())}


def read_bans(db: Path = DB) -> dict[str, Any]:
    """CrowdSec's active bans by kind. Raises root_records.SourceError."""
    if not db.exists():
        raise root_records.SourceError(NO_CROWDSEC, f"{db} does not exist")
    deadline = time.monotonic() + DB_TIMEOUT
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=DB_TIMEOUT)
        try:
            # A query still running at the deadline is interrupted (sqlite3.OperationalError).
            conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
            rows = conn.execute(_BANS_SQL, (MAX_GROUPS + 1,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as e:
        raise root_records.SourceError(UNREADABLE, f"{db} read-only: {e}") from e
    if len(rows) > MAX_GROUPS:
        raise root_records.SourceError(UNEXPECTED, f"{db}: more than {MAX_GROUPS} kinds of ban")
    try:
        return bans(rows)
    except ValueError as e:
        raise root_records.SourceError(UNEXPECTED, f"{db}: {e}") from e
