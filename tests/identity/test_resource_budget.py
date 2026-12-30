# SPDX-License-Identifier: Apache-2.0
"""The compose limits are the contract's resource budget (CONTRACT.md section 2.5): each role's
pids_limit is the recommended value, which is never below the minimum, and mem_limit is the
recommended memory."""
import json
from pathlib import Path

import pytest
import yaml

import boxmunge.identity as identity_pkg

_DIR = Path(identity_pkg.__file__).parent
BUDGET = json.loads((_DIR / "contract_v2" / "resource-budget.json").read_text())["roles"]
SERVICES = yaml.safe_load((_DIR / "compose.yml").read_text())["services"]


def test_the_budget_and_compose_name_the_same_roles():
    assert set(BUDGET) == set(SERVICES)


@pytest.mark.parametrize("role", sorted(BUDGET))
def test_pids_limit_is_the_recommended_value_and_not_below_the_minimum(role):
    pids = SERVICES[role]["pids_limit"]
    assert pids >= BUDGET[role]["min_pids_limit"]
    assert pids == BUDGET[role]["recommended_pids_limit"]


@pytest.mark.parametrize("role", sorted(BUDGET))
def test_mem_limit_is_the_recommended_value(role):
    assert SERVICES[role]["mem_limit"] == f"{BUDGET[role]['recommended_mem_limit_mib']}m"


def test_front_has_a_fixed_open_file_limit():
    """Its own connection cap is sized for this one; dockerd's default varies by host."""
    assert SERVICES["front"]["ulimits"] == {"nofile": {"soft": 1024, "hard": 1024}}


def test_signer_has_a_fixed_open_file_limit_and_no_swap():
    signer = SERVICES["signer"]
    assert signer["ulimits"] == {"nofile": {"soft": 1024, "hard": 1024}}
    assert signer["memswap_limit"] == signer["mem_limit"]
