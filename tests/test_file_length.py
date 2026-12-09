# SPDX-License-Identifier: Apache-2.0
"""Enforce the source-file size rule from CONTRIBUTING.md.

Source files over 650 lines prompt a review warning; over 900 they must be
split. The same limits apply to install.sh and the upgrade shim. Tests are
exempt: a long table-driven test file is not a design smell the way a long
module is.
"""
from __future__ import annotations

import warnings
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SOFT_LIMIT = 650
HARD_LIMIT = 900
SOURCE_ROOTS = [REPO / "src" / "boxmunge", REPO / "cli" / "src" / "boxmunge_cli"]

# The root upgrade shim and its libraries are bash, but just as much source.
SHIM_FILES = [REPO / "scripts" / "boxmunge-upgrade", *(REPO / "scripts" / "boxmunge-upgrade.d").glob("*.sh")]

SOURCE_FILES = sorted(
    [path for root in SOURCE_ROOTS for path in root.rglob("*.py") if "__pycache__" not in path.parts]
    + SHIM_FILES + [REPO / "install.sh"]
)


def test_source_roots_are_populated() -> None:
    assert len(SOURCE_FILES) > 50, "source discovery found too few files; check SOURCE_ROOTS"


@pytest.mark.parametrize("path", SOURCE_FILES, ids=lambda p: str(p.relative_to(REPO)))
def test_source_file_under_hard_limit(path: Path) -> None:
    lines = len(path.read_text().splitlines())
    assert lines <= HARD_LIMIT, (
        f"{path.relative_to(REPO)} has {lines} lines (hard limit {HARD_LIMIT}). "
        "Split it along a natural seam; see CONTRIBUTING.md."
    )


def test_source_files_over_soft_limit() -> None:
    oversized = []
    for path in SOURCE_FILES:
        lines = len(path.read_text().splitlines())
        if lines > SOFT_LIMIT:
            oversized.append(f"{path.relative_to(REPO)} ({lines} lines)")
    if oversized:
        warnings.warn(pytest.PytestWarning(
            f"Source files over the {SOFT_LIMIT}-line soft limit: " + ", ".join(oversized)),
            stacklevel=2)
