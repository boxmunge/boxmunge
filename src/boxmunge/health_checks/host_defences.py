# SPDX-License-Identifier: Apache-2.0
"""Health checks: fail2ban's sshd jail, CrowdSec's firewall bouncer and where
its bans apply, CrowdSec's sshd-session parser, swap.

install.sh sets each up and checks it (bootstrap/fail2ban.sh,
crowdsec-bouncer.sh, crowdsec-firewall.sh, crowdsec-acquis.sh, swap.sh); these
say whether that still holds. They warn, never error: the fix is the operator's, and `health` exiting 2 during an
upgrade's probation would roll the platform back.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import load_config
from boxmunge.health_checks.hardening import _hardening_env, _run
from boxmunge.paths import BoxPaths

BOUNCER = "crowdsec-firewall-bouncer"
PROC_SWAPS = Path("/proc/swaps")
# bootstrap/crowdsec-acquis.sh's parser handing sshd-session lines to the hub's.
SSHD_PARSER = Path("/etc/crowdsec/parsers/s01-boxmunge/sshd-session.yaml")
# bootstrap/crowdsec-firewall.sh's tables: (family, table, the set its rules match).
BAN_TABLES = (("ip", "crowdsec", "@crowdsec-blacklists"),
              ("ip6", "crowdsec6", "@crowdsec6-blacklists"))
BAN_HOOKS = ("input", "forward")
_RERUN = "re-run the installer (`sudo bash boxmunge-install.sh`), which sets it up and checks it"


def check_fail2ban(run=_run) -> HealthCheck:
    """fail2ban's sshd jail is running (`fail2ban-client` needs root)."""
    if os.geteuid() != 0:
        return HealthCheck("fail2ban", "skip",
                           "needs root to ask fail2ban (run `sudo boxmunge-server health`)")
    try:
        result = run(["fail2ban-client", "status", "sshd"], timeout=15)
    except FileNotFoundError:
        return HealthCheck("fail2ban", "warn", f"fail2ban is not installed: {_RERUN}")
    if result.returncode != 0:
        why = (result.stderr or result.stdout).strip() or f"exit {result.returncode}"
        return HealthCheck("fail2ban", "warn",
                           f"the sshd jail is not running ({why}), so nothing bans repeated "
                           f"SSH login failures; `sudo journalctl -u fail2ban` says why, then "
                           f"{_RERUN}")
    banned = next((line.split(":", 1)[1].strip() for line in result.stdout.splitlines()
                   if "Currently banned:" in line), "?")
    return HealthCheck("fail2ban", "ok", f"sshd jail running, {banned} address(es) banned")


def _firewall_bouncers(stdout: str) -> list[dict]:
    """Unrevoked firewall bouncers from `cscli bouncers list -o json` that have
    pulled decisions (a pull sets the type from the bouncer's User-Agent)."""
    listed = json.loads(stdout) or []
    if not isinstance(listed, list):
        raise ValueError(f"expected a list, got {type(listed).__name__}")
    return [b for b in listed if isinstance(b, dict) and not b.get("revoked")
            and str(b.get("type") or "").startswith(BOUNCER)]


def _cscli_installed() -> bool:
    return shutil.which("cscli", path=_hardening_env()["PATH"]) is not None


def check_crowdsec_bouncer(run=_run) -> HealthCheck:
    """The firewall bouncer is active and registered with CrowdSec."""
    name = "crowdsec-bouncer"
    if not _cscli_installed():
        return HealthCheck(name, "skip", "CrowdSec is not installed (--no-crowdsec)")
    try:
        active = run(["systemctl", "is-active", BOUNCER], timeout=10)
    except FileNotFoundError:
        return HealthCheck(name, "warn", "systemctl not available")
    if active.returncode != 0:
        return HealthCheck(name, "warn",
                           f"{BOUNCER} is not active, so CrowdSec's bans do not reach the "
                           f"firewall; `sudo systemctl status {BOUNCER}` says why, then {_RERUN}")
    if os.geteuid() != 0:
        return HealthCheck(name, "skip", f"{BOUNCER} active; its registration needs root to "
                                         f"check (run `sudo boxmunge-server health`)")
    result = run(["cscli", "bouncers", "list", "-o", "json"], timeout=30)
    if result.returncode != 0:
        why = result.stderr.strip() or f"exit {result.returncode}"
        return HealthCheck(name, "warn", f"`cscli bouncers list` failed ({why}), so the "
                                         f"bouncer's registration could not be checked")
    try:
        bouncers = _firewall_bouncers(result.stdout)
    except ValueError as e:  # json.JSONDecodeError is a ValueError
        return HealthCheck(name, "warn", f"`cscli bouncers list -o json` printed what "
                                         f"boxmunge cannot read ({e})")
    if not bouncers:
        return HealthCheck(name, "warn",
                           f"{BOUNCER} is active, but no firewall bouncer registered with "
                           f"CrowdSec has pulled its decisions (`sudo cscli bouncers list`); "
                           f"{_RERUN}")
    last = max(str(b.get("last_pull") or "") for b in bouncers)
    return HealthCheck(name, "ok", f"{BOUNCER} active and registered; last pull {last}")


def check_crowdsec_sshd(parser: Path = SSHD_PARSER) -> HealthCheck:
    """CrowdSec hands OpenSSH's sshd-session lines to its sshd parser."""
    name = "crowdsec-sshd"
    if not _cscli_installed():
        return HealthCheck(name, "skip", "CrowdSec is not installed (--no-crowdsec)")
    if not parser.is_file():
        return HealthCheck(name, "warn",
                           f"{parser} is missing, so CrowdSec's SSH scenarios see no failed "
                           f"login (OpenSSH logs them as sshd-session, which the hub's sshd "
                           f"parser does not read); {_RERUN}")
    return HealthCheck(name, "ok", "sshd-session's failed logins reach CrowdSec's SSH scenarios")


def _hooks_dropping(ruleset: dict, family: str, set_ref: str) -> set[str]:
    """The hooks of the chains in `nft -j list table` output with a rule
    `<family> saddr <set_ref> [counter] drop`, nothing else."""
    items = ruleset["nftables"]
    hooks = {c["name"]: c.get("hook") for c in (i.get("chain") for i in items) if c is not None}
    match = {"op": "==", "right": set_ref,
             "left": {"payload": {"protocol": family, "field": "saddr"}}}
    found = set()
    for rule in (i.get("rule") for i in items):
        if rule is None:
            continue
        exprs = rule["expr"]
        kinds = [next(iter(e)) for e in exprs]
        if kinds in (["match", "drop"], ["match", "counter", "drop"]) \
                and exprs[0]["match"] == match and hooks.get(rule["chain"]):
            found.add(hooks[rule["chain"]])
    return found


def check_crowdsec_firewall(run=_run) -> HealthCheck:
    """CrowdSec's bans are dropped on the input hook (the host's own ports)
    and the forward hook (the ports Docker publishes, DNAT'd to containers)."""
    name = "crowdsec-firewall"
    if not _cscli_installed():
        return HealthCheck(name, "skip", "CrowdSec is not installed (--no-crowdsec)")
    if os.geteuid() != 0:
        return HealthCheck(name, "skip", "needs root to read nftables "
                                         "(run `sudo boxmunge-server health`)")
    gaps = []
    for family, table, set_ref in BAN_TABLES:
        try:
            result = run(["nft", "-j", "-t", "list", "table", family, table], timeout=15)
        except FileNotFoundError:
            return HealthCheck(name, "warn", f"nft is not installed: {_RERUN}")
        if result.returncode != 0:
            gaps.append(f"table {family} {table} is not loaded")
            continue
        try:
            hooks = _hooks_dropping(json.loads(result.stdout), family, set_ref)
        except (ValueError, KeyError, TypeError, AttributeError, StopIteration) as e:
            return HealthCheck(name, "warn", f"`nft -j list table {family} {table}` printed "
                                             f"what boxmunge cannot read ({e!r})")
        lacking = [hook for hook in BAN_HOOKS if hook not in hooks]
        if lacking:
            gaps.append(f"table {family} {table} drops nothing on the {'/'.join(lacking)} hook")
    if gaps:
        return HealthCheck(name, "warn",
                           f"{'; '.join(gaps)}, so a banned address can still reach the host "
                           f"or the ports Docker publishes; {_RERUN}")
    return HealthCheck(name, "ok", "CrowdSec's bans are dropped on the input and forward hooks")


def check_swap(paths: BoxPaths, swaps: Path = PROC_SWAPS) -> HealthCheck:
    """Swap is on (/proc/swaps lists a device or file after its header),
    unless boxmunge.yml leaves swap to the operator."""
    if not load_config(paths, reads=("swap",))["swap"]["managed"]:
        return HealthCheck("swap", "skip", "not managed (swap: {managed: false} in boxmunge.yml)")
    try:
        lines = swaps.read_text().splitlines()[1:]
    except FileNotFoundError:
        return HealthCheck("swap", "warn", f"{swaps} is missing (not a Linux host?)")
    if not lines:
        return HealthCheck("swap", "warn",
                           "no swap is on, so a burst of memory use has the kernel kill a "
                           f"process at once; {_RERUN} (it makes /swapfile)")
    sizes = []
    for line in lines:
        fields = line.split()
        sizes.append(f"{fields[0]} {int(fields[2]) // 1024} MiB")
    return HealthCheck("swap", "ok", "swap on: " + ", ".join(sizes))
