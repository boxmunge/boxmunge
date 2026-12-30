# SPDX-License-Identifier: Apache-2.0
"""Health check: which addresses this box never bans by itself.

An empty list is how every box starts, so it is ok, with how to add one. Warns
when a tool's own file does not match the list (a change that did not finish)."""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge import crowdsec_policy, fail2ban_trust
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, load_config
from boxmunge.crowdsec_policy import CrowdsecPolicy, CrowdsecPolicyError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "trusted-addresses"


APPLY = "sudo boxmunge-server trust-ip apply"


def _behind(policy: CrowdsecPolicy) -> list[str]:
    """The tools whose own file does not match boxmunge.yml's list."""
    behind = []
    if (fail2ban_trust.FAIL2BAN_DIR / "jail.d").is_dir():
        wanted = [e.removesuffix("/32") if ":" not in e else e.removesuffix("/128")
                  for e in policy.allowlist]
        if fail2ban_trust.listed(fail2ban_trust.FAIL2BAN_DIR) != wanted:
            behind.append("fail2ban")
    allowlist = crowdsec_policy.CROWDSEC_DIR / "parsers" / "s02-enrich" / "boxmunge-operator-allowlist.yaml"
    if allowlist.parent.is_dir():
        held = allowlist.read_text(encoding="utf-8") if allowlist.is_file() else None
        if held != crowdsec_policy.allowlist_text(policy):
            behind.append("CrowdSec")
    return behind


def check_trusted_addresses(paths: BoxPaths) -> HealthCheck:
    try:
        policy = crowdsec_policy.crowdsec_policy(load_config(paths, reads=("crowdsec",)))
        behind = _behind(policy)
    except (ConfigError, CrowdsecPolicyError, OSError, UnicodeDecodeError) as e:
        return HealthCheck(NAME, "warn", f"cannot read the trusted addresses: {e}")
    if behind:
        return HealthCheck(NAME, "warn", f"{' and '.join(behind)} does not follow the "
                                         f"crowdsec.allowlist in boxmunge.yml; run: {APPLY}")
    if not policy.allowlist:
        return HealthCheck(NAME, "ok", "none: a burst of failed requests can ban your own address, "
                                       "SSH included. To exempt it: sudo boxmunge-server trust-ip add <ip>")
    return HealthCheck(NAME, "ok", f"{len(policy.allowlist)} address(es) or range(s) exempt from "
                                   "this box's own bans")
