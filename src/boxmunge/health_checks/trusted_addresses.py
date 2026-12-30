# SPDX-License-Identifier: Apache-2.0
"""Health check: which addresses this box never bans by itself.

An empty list is how every box starts, so it is ok, with how to add one."""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config
from boxmunge.crowdsec_policy import CrowdsecPolicyError, crowdsec_policy

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "trusted-addresses"


def check_trusted_addresses(paths: BoxPaths) -> HealthCheck:
    try:
        count = len(crowdsec_policy(load_config(paths, reads=("crowdsec",))).allowlist)
    except (ConfigError, CrowdsecPolicyError) as e:
        return HealthCheck(NAME, "warn", f"cannot read the trusted addresses: {e}")
    if not count:
        return HealthCheck(NAME, "ok", "none: a burst of failed requests can ban your own address, "
                                       "SSH included. To exempt it: sudo boxmunge-server trust-ip add <ip>")
    return HealthCheck(NAME, "ok", f"{count} address(es) or range(s) exempt from this box's own bans")
