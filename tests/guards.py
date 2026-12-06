# SPDX-License-Identifier: Apache-2.0
"""Marks the repo-wide guard tests `guard`, so `make check` runs them first.

A guard scans the tree (source, docs, workflows, requirements, images) instead
of exercising one module's behaviour, so any change can break one. Matching is
by file name: a new test file whose name fits GUARD_PATTERNS is a guard with no
further step. A guard whose name fits none sets `pytestmark = pytest.mark.guard`
itself. tests/test_guards.py fails if a pattern matches no file.
"""
from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

import pytest

GUARD_PATTERNS = (
    "*inventory*", "*census*", "*_static",
    "test_agent_docs_budget", "test_cdn_trust", "test_ci_*", "test_command_surface",
    "test_compose_images", "test_compose_project_name", "test_docker_env",
    "test_file_length", "test_help*", "test_https_only_downloads", "test_image_pins",
    "test_integration_images", "test_lock_freshness", "test_mcp_*",
    "test_onbox_install_pinning", "test_read_only_false_opt_out",
    "test_release_dir_links", "test_release_lint*", "test_release_notes",
    "test_release_pinning", "test_release_version", "test_release_workflow_notes",
    "test_remaining_raw_reads", "test_root_*", "test_system_image_*",
    "test_upgrade_notes", "test_start_paths_parity", "test_image_pin_start_paths",
    "test_registry_invariants", "test_plugin_api_doc",
)


def matches(path: Path, pattern: str) -> bool:
    return fnmatch(path.stem, pattern)


def is_guard_file(path: Path) -> bool:
    return any(matches(path, pattern) for pattern in GUARD_PATTERNS)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if is_guard_file(Path(str(item.path))):
            item.add_marker(pytest.mark.guard)
