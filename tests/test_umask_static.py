# SPDX-License-Identifier: Apache-2.0
"""install.sh and the upgrade shim set umask 022 before they do anything, so
the venv slots, bin/ wrappers and other platform files they (and the
bootstrap scripts install.sh runs, which inherit it) make are 0755/0644
whatever the caller's umask. tests/shim/test_upgrade_policy.sh checks the
shim's effective umask by running it."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def _statements(text: str) -> list[str]:
    """Each line's code, without a trailing comment, blank lines dropped."""
    code = (line.split(" #")[0].strip() for line in text.splitlines()
            if not line.lstrip().startswith("#"))
    return [line for line in code if line]


@pytest.mark.parametrize("script", ["install.sh", "scripts/boxmunge-upgrade"])
def test_umask_022_is_set_right_after_strict_mode(script: str) -> None:
    lines = _statements((REPO / script).read_text())
    start = lines.index("set -euo pipefail")
    # The shim pins its locale first; nothing before either creates a file.
    head = [line for line in lines[start + 1:start + 3] if line != "export LC_ALL=C"]
    assert head[0] == "umask 022", f"{script}: first statement after strict mode is {head[0]!r}"


def test_no_bootstrap_script_changes_the_umask_it_inherits() -> None:
    """A top-level umask in a bootstrap script would override install.sh's;
    a subshell's own (`( umask 077 ...`) is fine."""
    for path in sorted((REPO / "bootstrap").glob("*.sh")):
        for line in _statements(path.read_text()):
            assert not re.match(r"umask\b", line), f"{path.name}: {line}"
