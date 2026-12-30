# SPDX-License-Identifier: Apache-2.0
"""trust-ip: the addresses this box never bans by itself.

One list, boxmunge.yml's `crowdsec.allowlist`, followed by both tools that ban:
CrowdSec (crowdsec_policy) and fail2ban (fail2ban_trust). `add` also lifts a ban
already in force. The list covers the whole box, so changing it is root's."""
from __future__ import annotations

import ipaddress
import stat
import sys
import time
from typing import NoReturn

from boxmunge import crowdsec_policy, fail2ban_trust
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.config import ConfigError, check_text, load_config
from boxmunge.crowdsec_decisions import (
    PROBE_IP, DecisionError, banned, delete_decisions, range_decisions, stopped,
    wait_for_api,
)
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.offsite_config_edit import EditError, with_crowdsec_allowlist
from boxmunge.paths import BoxPaths
from boxmunge.settings_files import Refused, held, stat_and_text, write

COMMAND = "trust-ip"
_APPLY = "sudo boxmunge-server trust-ip apply"
# The settings lock is taken with a bounded wait (held's LOCK_WAIT): `backup-remote
# set` holds it while it waits for an answer, and install.sh runs `apply` unattended.
SETTLE = 3.0   # seconds before looking at a lifted ban again


def _fail(message: str) -> NoReturn:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def _address(text: str) -> str:
    """One address in its usual spelling. Never a range."""
    try:
        if "%" in text:
            raise ValueError
        addr = ipaddress.ip_address(text)
    except ValueError:
        hint = (" (one address at a time; a range goes in boxmunge.yml by hand)"
                if "/" in text else "")
        _fail(f"{text!r} is not a valid single IP address{hint}.")
    if addr.version == 6 and addr.ipv4_mapped:
        _fail(f"{text!r} is an IPv4-mapped IPv6 address; give the IPv4 form: {addr.ipv4_mapped}")
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
        _fail(f"{addr} is not an address you can connect from.")
    return str(addr)


def _entry(text: str) -> str:
    """An entry as `list` shows it: an address, or a range written by hand."""
    try:
        return _shown(str(ipaddress.ip_network(text, strict=True)))
    except ValueError:
        _fail(f"{text!r} is not an IP address or range.")


def _shown(network: str) -> str:
    net = ipaddress.ip_network(network)
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _entries(paths: BoxPaths) -> list[str]:
    policy = crowdsec_policy.crowdsec_policy(load_config(paths, reads=("crowdsec",)))
    return [_shown(e) for e in policy.allowlist]


def _covering(ip: str, entries: list[str]) -> str | None:
    addr = ipaddress.ip_address(ip)
    return next((e for e in entries if addr in ipaddress.ip_network(e)), None)


def _save(paths: BoxPaths, entries: list[str]) -> None:
    """Write the list (under the settings lock). An empty one takes the block out:
    boxmunge.yml may not hold an empty allowlist."""
    st, text = stat_and_text(paths.config_file)
    try:
        new = with_crowdsec_allowlist(text, entries or None)
        check_text(new, paths.config_file)
    except (EditError, ConfigError) as e:
        raise Refused(f"{paths.config_file} was not changed: {e}. Edit crowdsec.allowlist "
                      f"there by hand, then run: {_APPLY}") from e
    write(paths.config_file, st, new, stat.S_IMODE(st.st_mode))


def _apply(paths: BoxPaths) -> list[str]:
    """Make both tools follow the list (under the settings lock, so the last
    change made is the one in effect). What went wrong; one failing does not
    stop the other."""
    try:
        entries = tuple(_entries(paths))
    except (ConfigError, crowdsec_policy.CrowdsecPolicyError) as e:
        return [str(e)]
    problems = []
    try:
        if fail2ban_trust.apply(entries):
            print("fail2ban: updated.")
    except fail2ban_trust.Fail2banError as e:
        problems.append(str(e))
    if crowdsec_policy.CROWDSEC_DIR.is_dir():
        try:
            changed = crowdsec_policy.apply(paths)
            if stopped():
                if changed:
                    print("CrowdSec: updated. It is stopped, and reads the list when it starts.")
            elif changed:
                print("CrowdSec: updated; waiting for it to come back...", flush=True)
                wait_for_api()
            elif entries:
                banned(PROBE_IP)   # one that is meant to run and does not follows nothing: say so
        except (crowdsec_policy.CrowdsecPolicyError, DecisionError) as e:
            problems.append(str(e))
    return problems


def _lift_crowdsec(ip: str) -> str | None:
    """Lift CrowdSec's ban on ip. Why it is still blocked, or None. Looked at
    again once: the engine a reload just replaced may have banned it last."""
    for attempt in range(2):
        ranges = range_decisions(ip)
        if ranges:
            return (f"{ip} is still blocked by {len(ranges)} range ban(s), which are not lifted "
                    f"here (that would unban every address in the range). To lift one: "
                    + "; ".join(f"sudo cscli decisions delete --range {r}" for r in ranges))
        if delete_decisions(ip):
            print(f"CrowdSec: lifted its ban on {ip}.")
        if attempt == 0:
            time.sleep(SETTLE)
        if not banned(ip):
            return None
    return f"CrowdSec banned {ip} again as soon as its ban was lifted"


def _lift(ip: str) -> list[str]:
    """Lift the bans on ip already in force. What still blocks it."""
    problems = []
    try:
        if fail2ban_trust.lift(ip):
            print(f"fail2ban: lifted its ban on {ip}.")
    except fail2ban_trust.Fail2banError as e:
        problems.append(f"fail2ban may still ban {ip}: {e}")
    if crowdsec_policy.CROWDSEC_DIR.is_dir():
        try:
            if stopped():
                print(f"CrowdSec is stopped, so a ban it already made on {ip} could not be looked "
                      f"for. Once it runs again: sudo boxmunge-server trust-ip add {ip}")
                return problems
            blocked = _lift_crowdsec(ip)
        except DecisionError as e:
            blocked = f"CrowdSec may still ban {ip}: {e}"
        problems += [blocked] if blocked else []
    return problems


def _finish(paths: BoxPaths, problems: list[str], again: str) -> None:
    if not problems:
        return
    for problem in problems:
        log_error(COMMAND, problem, paths)
        print(f"ERROR: {problem}", file=sys.stderr)
    print(f"Once that is fixed, run: {again}", file=sys.stderr)
    sys.exit(1)


def _add(paths: BoxPaths, text: str) -> None:
    ip = _address(text)
    with held(paths, None, wait=False):
        entries = _entries(paths)
        covering = _covering(ip, entries)
        if covering is None:
            _save(paths, [*entries, ip])
            log_operation(COMMAND, f"{ip} added to the trusted addresses", paths)
        else:
            print(f"{ip} is already on the list" + ("." if covering == ip else f", in {covering}."))
        problems = _apply(paths)
    _finish(paths, problems + _lift(ip), f"sudo boxmunge-server trust-ip add {ip}")
    print(f"Trusted {ip}: this box's own bans no longer apply to it.")


def _remove(paths: BoxPaths, text: str) -> None:
    entry = _entry(text)
    with held(paths, None, wait=False):
        entries = _entries(paths)
        if entry not in entries:
            covering = None if "/" in entry else _covering(entry, entries)
            _fail(f"{entry} is not on the list" + (f"; {covering}, which contains it, is."
                                                  if covering else ".")
                  + f" If an earlier remove did not finish, run: {_APPLY}")
        _save(paths, [e for e in entries if e != entry])
        log_operation(COMMAND, f"{entry} removed from the trusted addresses", paths)
        problems = _apply(paths)
    _finish(paths, problems, _APPLY)
    print(f"No longer trusted: {entry}.")


def _list(paths: BoxPaths) -> None:
    entries = _entries(paths)
    print("\n".join(entries) if entries else
          "No address is trusted. To add yours: sudo boxmunge-server trust-ip add <ip>")


def cmd_trust_ip(args: list[str]) -> None:
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=2).positional
    verb, rest = parsed[0], parsed[1:]
    if verb not in ("add", "remove", "list", "apply"):
        usage_error(COMMAND, f"unknown verb {verb!r}")
    if len(rest) != (1 if verb in ("add", "remove") else 0):
        usage_error(COMMAND, f"{verb} takes " + ("one address" if not rest else "no address"))
    if verb != "list" and not running_as_root():
        _fail(f"{COMMAND} {verb} changes the box's ban settings. Run: "
              f"sudo boxmunge-server {COMMAND} {' '.join(parsed)}")
    paths = BoxPaths()
    try:
        if verb == "add":
            _add(paths, rest[0])
        elif verb == "remove":
            _remove(paths, rest[0])
        elif verb == "list":
            _list(paths)
        else:
            with held(paths, None, wait=False):
                problems = _apply(paths)
            _finish(paths, problems, _APPLY)
            print("The trusted addresses are applied.")
    except (Refused, ConfigError, crowdsec_policy.CrowdsecPolicyError) as e:
        _fail(str(e))
