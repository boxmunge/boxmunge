# SPDX-License-Identifier: Apache-2.0
"""The identity service is niobiumm. Its earlier name, and that name's `tng`
shorthand (`tng-`, `TNG_`, `#tngiv_`, token prefixes, cookie names), must not
come back anywhere boxmunge ships, documents or tests. It never shipped in a
release, so no upgrade note needs to name it and nothing is allowlisted.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCOPE = ("src", "scripts", "systemd", "docs", ".github", "tests", "bootstrap")
OLD = re.compile(r"tungstenn|tng", re.IGNORECASE)


def _files() -> list[Path]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", *SCOPE],
                         check=True, capture_output=True).stdout
    me = Path(__file__).resolve()
    return [REPO / n for n in out.decode().split("\0") if n and (REPO / n).resolve() != me]


def test_the_old_identity_name_is_gone():
    hits = []
    for path in _files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        hits += [f"{path.relative_to(REPO)}:{number}: {line.strip()[:160]}"
                 for number, line in enumerate(text.splitlines(), 1) if OLD.search(line)]
    assert hits == [], "rename these to niobiumm / nbm:\n" + "\n".join(hits)
