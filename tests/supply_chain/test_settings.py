# SPDX-License-Identifier: Apache-2.0
import pytest

from boxmunge.config import DEFAULTS
from boxmunge.config_values import Problem, value_problems
from boxmunge.security_overlay import SecurityValidationError, validate_security_block
from boxmunge.supply_chain.settings import (
    COOLDOWN_DEFAULT_HOURS, COOLDOWN_MAX_HOURS, cooldown_floor_refusal, cooldown_hours,
    ignored_cooldown_warning,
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


def test_a_project_may_only_lengthen_the_cooldown() -> None:
    """SHELL-03: the project's value counts only above the host's; lowering
    the cooldown, or turning it off, is the operator's (the host config)."""
    config = {"security": {"cooldown_hours": 24}}
    assert cooldown_hours({"security": {"cooldown_hours": 0}}, config) == 24
    assert cooldown_hours({"security": {"cooldown_hours": 12}}, config) == 24
    assert cooldown_hours({"security": {"cooldown_hours": 48}}, config) == 48
    assert cooldown_hours({}, config) == 24
    assert cooldown_hours({"security": {"profile": "default"}}, config) == 24


def test_host_zero_turns_the_cooldown_off_for_the_box() -> None:
    config = {"security": {"cooldown_hours": 0}}
    assert cooldown_hours({}, config) == 0
    assert cooldown_hours({"security": {"cooldown_hours": 0}}, config) == 0
    # Lengthening stays the project's choice.
    assert cooldown_hours({"security": {"cooldown_hours": 24}}, config) == 24


@pytest.mark.parametrize("project,host,refused", [
    (0, 24, True), (12, 24, True), (24, 24, False), (48, 24, False), (0, 0, False), (None, 24, False),
])
def test_a_lower_project_value_is_refused_naming_both(project, host, refused) -> None:
    manifest = {} if project is None else {"security": {"cooldown_hours": project}}
    config = {"security": {"cooldown_hours": host}}
    why = cooldown_floor_refusal(manifest, config, "/opt/boxmunge/config/boxmunge.yml")
    if not refused:
        assert why is None and ignored_cooldown_warning(manifest, config, "x") is None
        return
    assert f"security.cooldown_hours: {project}" in why and f"this box's {host}" in why
    assert "/opt/boxmunge/config/boxmunge.yml (the operator) instead" in why
    warning = ignored_cooldown_warning(manifest, config, "/opt/boxmunge/config/boxmunge.yml")
    assert f"security.cooldown_hours: {project}" in warning and "is ignored" in warning
    assert f"{host}h applies" in warning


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
