# SPDX-License-Identifier: Apache-2.0
"""Every guard name pattern still matches a test file (none went stale)."""
from __future__ import annotations

from pathlib import Path

import pytest

from tests.guards import GUARD_PATTERNS, is_guard_file, matches

TESTS = Path(__file__).parent


@pytest.mark.parametrize("pattern", GUARD_PATTERNS)
def test_pattern_matches_a_test_file(pattern):
    assert any(matches(p, pattern) for p in TESTS.rglob("test_*.py")), (
        f"{pattern!r} in tests/guards.py matches no test file; remove or fix it")


def test_this_file_is_not_a_guard():
    assert not is_guard_file(Path(__file__))
