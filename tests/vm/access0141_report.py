# SPDX-License-Identifier: Apache-2.0
"""results.md of vm-access-0141.py: one line for each row, with its verdict."""
from __future__ import annotations

import json
from collections import Counter

import access0141_box as box

ROW_MODULES = tuple(f"access0141_rows_{part}" for part in (
    "upgrade", "scope", "revoke", "request", "rollback", "stop", "repair", "recovery", "more", "aide", "first"))


def write() -> None:
    known = json.loads(box.VERDICTS.read_text()) if box.VERDICTS.exists() else {}
    lines, count = [], Counter()
    for ident, entry in box.ROWS.items():
        got = known.get(ident, {"verdict": "NOT RUN", "why": "not reached", "at": ""})
        count[got["verdict"]] += 1
        why = " ".join(got["why"].split()).replace("|", "\\|")[:400]
        lines.append(f"| {ident} | {entry['title']} | {entry['base']} | {got.get('commit', '')} | **{got['verdict']}** | "
                     f"{why or 'transcript.md, section ' + ident} |")
    head = ", ".join(f"{count[v]} {v}" for v in ("PASS", "FAIL", "NOT RUN"))
    notes = box.EVIDENCE / "findings.txt"
    (box.EVIDENCE / "results.md").write_text(
        f"# VM rehearsal of 0.14.1: results\n\n{head}. Evidence of row X: `transcript.md`, the last section "
        f"\"## X\".\n\n{notes.read_text() if notes.exists() else ''}\n"
        "| Row | What | Base | Commit | Verdict | Evidence or reason |\n|---|---|---|---|---|---|\n" + "\n".join(lines) + "\n")
    print(head)
