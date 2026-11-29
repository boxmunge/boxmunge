# SPDX-License-Identifier: Apache-2.0
import pytest

from boxmunge.config import DEFAULTS
from boxmunge.config_values import Problem, value_problems
from boxmunge.security_overlay import SecurityValidationError, validate_security_block
from boxmunge.supply_chain.settings import (
    COOLDOWN_DEFAULT_HOURS, COOLDOWN_MAX_HOURS, cooldown_hours,
)

REFUSAL = ("security.cooldown_hours above 72 is refused: past about three days, "
           "waiting costs more than it protects")


def test_constants() -> None:
    assert (COOLDOWN_DEFAULT_HOURS, COOLDOWN_MAX_HOURS) == (24, 72)


@pytest.mark.parametrize("hours", [0, 24, 72])
def test_cooldown_hours_accepted(hours: int) -> None:
    validate_security_block({"cooldown_hours": hours}, "project")
    validate_security_block({"cooldown_hours": hours}, "project")


def test_cooldown_hours_bounds() -> None:
    with pytest.raises(SecurityValidationError) as refused:
        validate_security_block({"cooldown_hours": 73}, "project")
    assert REFUSAL in str(refused.value)
    assert "SECURITY.md#cooldown" in str(refused.value)
    for bad in (-1, True, "24", 24.0):
        with pytest.raises(SecurityValidationError, match="cooldown_hours"):
            validate_security_block({"cooldown_hours": bad}, "project")


def test_cooldown_hours_is_project_only() -> None:
    with pytest.raises(SecurityValidationError, match="only valid at the project level"):
        validate_security_block({"cooldown_hours": 24}, "service:web")


def test_project_value_wins_over_host() -> None:
    config = {"security": {"cooldown_hours": 24}}
    assert cooldown_hours({"security": {"cooldown_hours": 0}}, config) == 0
    assert cooldown_hours({"security": {"cooldown_hours": 48}}, config) == 48
    assert cooldown_hours({}, config) == 24
    assert cooldown_hours({"security": {"profile": "default"}}, config) == 24


def test_host_default_is_24() -> None:
    assert DEFAULTS["security"]["cooldown_hours"] == 24


def test_host_value_over_72_refused() -> None:
    config = {**DEFAULTS, "security": {"cooldown_hours": 73}}
    problems = [p for p in value_problems_for(config) if p.setting == "security.cooldown_hours"]
    assert len(problems) == 1 and REFUSAL in problems[0].message


def value_problems_for(config: dict) -> list[Problem]:
    config = {"hostname": "h", "admin_email": "a@example.com", **config}
    for key, default in DEFAULTS.items():
        config.setdefault(key, default)
    return value_problems(config, "config.yml")
