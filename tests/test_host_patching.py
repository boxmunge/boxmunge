"""host_patching in boxmunge.yml: Docker is patched in the window by default;
holding it for manual patching needs an explicit acceptance of the risk, and
only the operator's file can say so."""
from __future__ import annotations

import copy
from datetime import datetime
from pathlib import Path

import pytest

from boxmunge import shell
from boxmunge.config import DEFAULTS
from boxmunge.config_values import value_problems
from boxmunge.host_patching import RISK, parse_window

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"


def _problems(**block) -> list:
    config = copy.deepcopy(DEFAULTS)
    config.update(hostname="box", admin_email="ops@example.com")
    config["host_patching"].update(block)
    return value_problems(config, "boxmunge.yml")


def test_the_default_patches_docker_in_the_window() -> None:
    assert DEFAULTS["host_patching"]["docker"] == "window"
    assert DEFAULTS["host_patching"]["window"] == "03:00-05:00"
    assert _problems() == []


def test_manual_without_the_acceptance_is_refused_naming_the_risk() -> None:
    problems = _problems(docker="manual")
    assert [p.setting for p in problems] == ["host_patching.docker"]
    assert "accept_unpatched_docker: true" in problems[0].message
    assert RISK in problems[0].message


def test_manual_with_the_acceptance_stands() -> None:
    assert _problems(docker="manual", accept_unpatched_docker=True) == []


@pytest.mark.parametrize("block, setting", [
    ({"docker": "nightly"}, "host_patching.docker"),
    ({"docker": False}, "host_patching.docker"),
    ({"window": "3-5"}, "host_patching.window"),
    ({"window": "03:00-03:00"}, "host_patching.window"),
    ({"window": "24:00-05:00"}, "host_patching.window"),
    ({"accept_unpatched_docker": "yes"}, "host_patching.accept_unpatched_docker"),
])
def test_a_wrong_value_is_named(block: dict, setting: str) -> None:
    assert setting in [p.setting for p in _problems(**block)]


@pytest.mark.parametrize("window, clock, inside", [
    ("03:00-05:00", "03:00", True), ("03:00-05:00", "04:59", True),
    ("03:00-05:00", "05:00", False), ("03:00-05:00", "02:59", False),
    ("23:30-01:30", "23:45", True), ("23:30-01:30", "01:00", True),
    ("23:30-01:30", "12:00", False),
])
def test_the_window_is_local_time_and_may_cross_midnight(
        window: str, clock: str, inside: bool) -> None:
    parsed = parse_window(window)
    assert parsed is not None
    assert parsed.holds(datetime.fromisoformat(f"2026-12-02T{clock}")) is inside


def test_the_setting_is_reachable_only_from_boxmunge_yml() -> None:
    """No project manifest, API action, MCP tool or deploy-shell command reads
    or writes it; patching itself is root's (not in the deploy shell)."""
    for path in [*SRC.glob("api/**/*.py"), *SRC.glob("mcp*.py"), *SRC.glob("manifest*.py")]:
        assert "host_patching" not in path.read_text(), path
    assert "docker-patch" not in shell.ALLOWED_COMMANDS
