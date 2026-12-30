# SPDX-License-Identifier: Apache-2.0
"""CrowdSec policy: an operator allowlist and a gentler generic 401/403 ban.

boxmunge.yml's optional `crowdsec` block names addresses never banned for
what CrowdSec detects on this box, every scenario included (SSH brute force
too, so list only your own addresses; default: none). A parser whitelist does
not stop decisions pulled from CrowdSec's central API or added by hand with
`cscli decisions add`, and does not lift an existing ban:

    crowdsec:
      allowlist: ["203.0.113.7", "2001:db8::/48"]

Independently of that block, `apply` tunes the two generic auth-failure
scenarios (LePresidente/http-generic-401-bf and -403-bf), which a few
legitimate mistyped passwords or a busy app can trip: the ban is 10 minutes
(a profile at the top of profiles.yaml, between marker comments) and the
bucket holds 30 events (a boxmunge-owned regular file replacing the hub's
http-generic-bf.yaml symlink). Every other scenario and the 4h default
profile are untouched. CrowdSec is reloaded once, only if
something changed; a stopped one stays stopped and reads the files when it starts. When the reload fails the files go back to what
they were, so the next run writes and reloads again.
"""
from __future__ import annotations

import ipaddress
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.config import ConfigError, load_config
from boxmunge.config_values import crowdsec_problem
from boxmunge.crowdsec_files import restorer, sync_file
from boxmunge.crowdsec_self import self_allowlist_text

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

CROWDSEC_DIR = Path("/etc/crowdsec")
BEGIN = "# >>> boxmunge crowdsec tuning (managed, do not edit)"
END = "# <<< boxmunge crowdsec tuning"

PROFILE_BLOCK = f"""{BEGIN}
name: boxmunge_generic_auth_short_ban
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip" && Alert.GetScenario() in ["LePresidente/http-generic-401-bf", "LePresidente/http-generic-403-bf"]
decisions:
 - type: ban
   duration: 10m
on_success: break
---
{END}
"""

# The hub's http-generic-bf.yaml with capacity 30 on the 401 and 403 documents.
_SCENARIO_HEAD = """# 404 scan
type: leaky
#debug: true
name: crowdsecurity/http-generic-bf
description: "Detect generic http brute force"
filter: "evt.Meta.service == 'http' && evt.Meta.sub_type == 'auth_fail'"
groupby: evt.Meta.source_ip
capacity: 5
leakspeed: "10s"
blackhole: 1m
labels:
 service: http
 type: bf
 remediation: true
"""
_SCENARIO_TEMPLATE = """---
# {title}
type: leaky
#debug: true
name: LePresidente/http-generic-{code}-bf
description: "{description}"
filter: "evt.Meta.log_type == 'http_access-log' && evt.Parsed.verb == 'POST' && evt.Meta.http_status == '{code}'"
groupby: evt.Meta.source_ip
capacity: 30
leakspeed: "10s"
blackhole: 1m
labels:
 service: http
 type: bf
 remediation: true
"""


class CrowdsecPolicyError(Exception):
    """The CrowdSec policy could not be applied; the message says why."""


@dataclass(frozen=True)
class CrowdsecPolicy:
    allowlist: tuple[str, ...]


def crowdsec_policy(config: dict[str, Any]) -> CrowdsecPolicy:
    """The `crowdsec` settings; an absent block is an empty allowlist."""
    if "crowdsec" not in config:
        return CrowdsecPolicy(())
    problem = crowdsec_problem(config["crowdsec"])
    if problem is not None:
        raise CrowdsecPolicyError(f"'crowdsec' in boxmunge.yml must be {problem}")
    return CrowdsecPolicy(tuple(dict.fromkeys(
        str(ipaddress.ip_network(e, strict=True)) for e in config["crowdsec"]["allowlist"])))


def allowlist_text(policy: CrowdsecPolicy) -> str | None:
    """The allowlist parser file, or None for an empty allowlist (no file)."""
    if not policy.allowlist:
        return None
    ips, cidrs = [], []
    for entry in policy.allowlist:
        network = ipaddress.ip_network(entry, strict=False)
        if network.prefixlen == network.max_prefixlen:
            ips.append(str(network.network_address))
        else:
            cidrs.append(str(network))
    lines = []
    for key, items in (("ip", ips), ("cidr", cidrs)):
        if items:
            lines += [f"  {key}:"] + [f'    - "{i}"' for i in items]
    return ("# Managed by boxmunge (boxmunge.yml 'crowdsec'); rewritten by _crowdsec-apply.\n"
            "name: boxmunge/operator-allowlist\n"
            'description: "Never ban the operator\'s own addresses (boxmunge.yml crowdsec)"\n'
            "whitelist:\n"
            '  reason: "boxmunge: operator allowlist"\n' + "\n".join(lines) + "\n")


def profiles_with_block(text: str) -> str:
    """profiles.yaml with boxmunge's marked block: replaced where it is, or
    added at the top. Everything outside the markers is left as it is."""
    if (BEGIN in text) != (END in text):
        raise CrowdsecPolicyError("profiles.yaml has only one of the start and end markers of "
                                  "boxmunge's crowdsec tuning; remove the stray marker line "
                                  "(or both markers and what lies between them) by hand")
    if text.count(BEGIN) > 1 or text.count(END) > 1:
        raise CrowdsecPolicyError("profiles.yaml has boxmunge's crowdsec tuning markers more "
                                  "than once; remove all but one pair (or all) by hand")
    if BEGIN not in text:
        return PROFILE_BLOCK + text
    start = text.index(BEGIN)
    end = text.find(END + "\n", start)
    if end == -1:
        raise CrowdsecPolicyError("profiles.yaml has the start marker of boxmunge's crowdsec "
                                  "tuning but not its end marker line")
    return text[:start] + PROFILE_BLOCK + text[end + len(END) + 1:]


def scenario_file_text() -> str:
    """boxmunge's replacement for the hub's http-generic-bf.yaml."""
    return (_SCENARIO_HEAD
            + _SCENARIO_TEMPLATE.format(
                title="Generic 401 Authorization Errors", code="401",
                description="Detect generic 401 Authorization error brute force")
            + _SCENARIO_TEMPLATE.format(
                title="Generic 403 Forbidden (Authorization) Errors", code="403",
                description="Detect generic 403 Forbidden (Authorization) error brute force"))


def apply(paths: BoxPaths, *, crowdsec_dir: Path = CROWDSEC_DIR) -> list[str]:
    """Make CrowdSec follow boxmunge.yml's `crowdsec` block and boxmunge's
    401/403 tuning. Returns what changed; raises CrowdsecPolicyError. Every
    precondition is checked before anything is written."""
    try:
        policy = crowdsec_policy(load_config(paths, reads=("crowdsec",)))
    except ConfigError as e:
        raise CrowdsecPolicyError(str(e)) from e
    if not crowdsec_dir.is_dir():
        raise CrowdsecPolicyError(f"CrowdSec is not installed: {crowdsec_dir} does not exist")
    allowlist = crowdsec_dir / "parsers" / "s02-enrich" / "boxmunge-operator-allowlist.yaml"
    self_allowlist = crowdsec_dir / "parsers" / "s02-enrich" / "boxmunge-self-allowlist.yaml"
    profiles = crowdsec_dir / "profiles.yaml"
    scenario = crowdsec_dir / "scenarios" / "http-generic-bf.yaml"
    if not scenario.is_symlink() and not scenario.exists():
        raise CrowdsecPolicyError(
            f"{scenario} does not exist; CrowdSec's http-generic-bf scenario is not installed "
            f"(install the crowdsecurity/caddy collection first)")
    if not profiles.is_file():
        raise CrowdsecPolicyError(f"{profiles} does not exist; CrowdSec's profiles file is missing")
    try:
        new_profiles = profiles_with_block(profiles.read_text(encoding="utf-8"))
    except UnicodeDecodeError as e:
        raise CrowdsecPolicyError(f"{profiles} is not valid UTF-8 ({e}); fix the file by hand") from e
    except OSError as e:
        raise CrowdsecPolicyError(f"CrowdSec's policy was not applied under {crowdsec_dir}: {e}") from e
    try:
        put_back = [restorer(p) for p in (allowlist, self_allowlist, profiles, scenario)]
        changed = []
        if sync_file(allowlist, allowlist_text(policy)):
            changed.append("CrowdSec's operator allowlist")
        if sync_file(self_allowlist, self_allowlist_text(paths)):
            changed.append("CrowdSec's allowlist for the box's own addresses")
        if sync_file(profiles, new_profiles):
            changed.append("the generic 401/403 ban length")
        if sync_file(scenario, scenario_file_text()):
            changed.append("the generic 401/403 threshold")
    except OSError as e:
        raise CrowdsecPolicyError(f"CrowdSec's policy was not applied under {crowdsec_dir}: {e}") from e
    if changed:
        try:
            subprocess.run(["systemctl", "try-reload-or-restart", "crowdsec"], check=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as e:
            try:
                for restore in put_back:
                    restore()
            except OSError as again:
                raise CrowdsecPolicyError(
                    f"reloading CrowdSec failed ({e}), and its files under {crowdsec_dir} could "
                    f"not be put back ({again}): they are written but not live. Restart CrowdSec "
                    f"as root: systemctl restart crowdsec") from e
            # Left in place, the files would match next time and never be loaded.
            raise CrowdsecPolicyError(
                f"CrowdSec's policy is not applied ({', '.join(changed)}): reloading CrowdSec "
                f"(systemctl try-reload-or-restart) failed ({e}). Its files were put back, so the "
                f"next run tries again. Restarting CrowdSec (systemctl restart crowdsec) needs root; if it will not start, see 'journalctl -u crowdsec'.") from e
    return changed
