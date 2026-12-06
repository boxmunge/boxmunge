# SPDX-License-Identifier: Apache-2.0
"""scripts/changed-tests.py maps changed files to the test files that import them."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("changed_tests", REPO / "scripts" / "changed-tests.py")
changed_tests = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(changed_tests)


def test_module_of_maps_source_paths_only():
    assert changed_tests.module_of("src/boxmunge/paths.py") == "boxmunge.paths"
    assert changed_tests.module_of("src/boxmunge/commands/__init__.py") == "boxmunge.commands"
    assert changed_tests.module_of("tests/test_paths.py") is None
    assert changed_tests.module_of("docs/x.md") is None


def test_a_changed_module_selects_the_tests_that_import_it():
    chosen = changed_tests.select({"src/boxmunge/paths.py"})
    assert "tests/test_paths.py" in chosen
    assert all(not c.startswith("tests/integration/") for c in chosen)


def test_a_changed_test_file_selects_itself():
    assert changed_tests.select({"tests/test_guards.py"}) == ["tests/test_guards.py"]


def test_nothing_relevant_changed_selects_nothing():
    assert changed_tests.select({"README.md"}) == []
