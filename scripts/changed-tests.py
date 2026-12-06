#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print the unit test files that cover what changed against a base ref.

Best effort, by import text: a changed src/boxmunge/a/b.py selects every test
file under tests/ (not integration/vm) that mentions `boxmunge.a.b` or
`from boxmunge.a import b`; a changed test file selects itself. Indirect
users of a module are not found, and CI's full run stays the authority.

Usage: scripts/changed-tests.py [BASE_REF]   (default origin/main)
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = Path("src")
SKIP_DIRS = {"integration", "vm"}


def git(*args: str) -> list[str]:
    out = subprocess.run(["git", *args], cwd=REPO, check=True, capture_output=True, text=True)
    return [line for line in out.stdout.split("\0") if line]


def changed_files(base: str) -> set[str]:
    # Committed and uncommitted changes against the base, plus new untracked files.
    return set(git("diff", "--name-only", "-z", base)) | set(git("ls-files", "-z", "-o", "--exclude-standard"))


def module_of(path: str) -> str | None:
    p = Path(path)
    if p.suffix != ".py" or SRC not in p.parents:
        return None
    parts = list(p.relative_to(SRC).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if parts else None


def pattern_for(module: str) -> re.Pattern[str]:
    parent, _, leaf = module.rpartition(".")
    alts = [rf"\b{re.escape(module)}\b"]
    if parent:
        alts.append(rf"from {re.escape(parent)} import [^\n]*\b{re.escape(leaf)}\b")
    return re.compile("|".join(alts))


def test_files() -> list[Path]:
    root = REPO / "tests"
    return [p for p in root.rglob("test_*.py") if not SKIP_DIRS & set(p.relative_to(root).parts)]


def select(changed: set[str]) -> list[str]:
    chosen = {c for c in changed
              if re.fullmatch(r"tests/(?:\w+/)*test_\w+\.py", c)
              and not SKIP_DIRS & set(Path(c).parts) and (REPO / c).exists()}
    regexes = [pattern_for(m) for m in map(module_of, changed) if m]
    if regexes:
        for path in test_files():
            text = path.read_text(encoding="utf-8")
            if any(r.search(text) for r in regexes):
                chosen.add(str(path.relative_to(REPO)))
    return sorted(chosen)


def main(argv: list[str]) -> int:
    print("\n".join(select(changed_files(argv[1] if len(argv) > 1 else "origin/main"))))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
