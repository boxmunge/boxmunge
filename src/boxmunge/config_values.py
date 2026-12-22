# SPDX-License-Identifier: Apache-2.0
"""The shape and value of each setting in the host configuration.

read_config runs these on the config with its defaults applied. What a
caller does with the result is its own: an interactive command refuses on
any of them, an unattended job only on the settings it reads (load_config).
Two blocks are checked by their one reader instead: `kev` (cve.kev_refresh)
and `userns` (userns.offset, which writes it).

No message here holds a setting's value: boxmunge.yml carries secrets (a
webhook URL, the Pushover keys, whatever was pasted on the wrong line), and
these messages go to the log, to alerts and to the API. Each names the
setting, what it must be and the kind of thing found.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable, Iterable, NamedTuple

from boxmunge.alert_channels import list_problems as alert_channel_problems
from boxmunge.host_patching import DOCKER_MODES, acknowledgement_problem, parse_window
from boxmunge.manifest_fields import VALID_STRATEGIES
from boxmunge.backup_signing_config import setting_problems as signing_problems
from boxmunge.retention_config import setting_problems as retention_problems
from boxmunge.supply_chain.settings import cooldown_problem


class Problem(NamedTuple):
    """A setting that is not what it must be."""
    setting: str  # dotted, e.g. "health.alert_threshold"; a block's own name if it is no mapping
    message: str


# None when the value is right, else (what it must be, the kind of thing found).
Check = Callable[[Any], "tuple[str, str] | None"]


def found(value: Any) -> str:
    """The kind of thing a value is, never the value."""
    if value is None:
        return "nothing"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, int):
        return "a whole number"
    if isinstance(value, float):
        return "a decimal number"
    if isinstance(value, str):
        return "a string" if value else "an empty string"
    if isinstance(value, list):
        return "a list"
    if isinstance(value, dict):
        return "a mapping"
    return f"a {type(value).__name__}"


def _whole_number(low: int, high: int | None = None) -> Check:
    """An integer in range. bool is an int to Python, and never one here:
    `alert_threshold: true` is a mistake, not 1."""
    what = (f"a whole number of at least {low}" if high is None
            else f"a whole number from {low} to {high}")

    def check(value: Any) -> tuple[str, str] | None:
        if not isinstance(value, int) or isinstance(value, bool):
            return what, found(value)
        if value < low or (high is not None and value > high):
            return what, "one outside that range"
        return None
    return check


def _boolean(value: Any) -> tuple[str, str] | None:
    return None if isinstance(value, bool) else ("true or false", found(value))


def _text(value: Any) -> tuple[str, str] | None:
    return None if isinstance(value, str) and value else ("a non-empty string", found(value))


def _optional_text(value: Any) -> tuple[str, str] | None:
    if value is None or isinstance(value, str):
        return None
    return 'a string ("" when unset)', found(value)


def _strategy(value: Any) -> tuple[str, str] | None:
    if isinstance(value, str) and value in VALID_STRATEGIES:
        return None
    return (f"one of {', '.join(VALID_STRATEGIES)}",
            "another string" if isinstance(value, str) else found(value))


def _docker_mode(value: Any) -> tuple[str, str] | None:
    if isinstance(value, str) and value in DOCKER_MODES:
        return None
    return " or ".join(DOCKER_MODES), "another string" if isinstance(value, str) else found(value)


def _window(value: Any) -> tuple[str, str] | None:
    if parse_window(value) is not None:
        return None
    return ('a local time range "HH:MM-HH:MM" of two different times, e.g. "05:00-06:00"',
            "another string" if isinstance(value, str) else found(value))


# The events a webhook can subscribe to (webhooks.webhook_safe's callers).
WEBHOOK_EVENTS = ("deploy", "stage", "promote", "unstage", "rollback")


def hook_events(hook: dict[str, Any]) -> list[str] | None:
    """The events a hook subscribes to, or None when `events` is not a
    list of names. One known event name on its own is that one event:
    `events: deploy` fired before these checks existed, and still does."""
    events = hook.get("events", [])
    if isinstance(events, str):
        return [events] if events in WEBHOOK_EVENTS else None
    if isinstance(events, list) and all(isinstance(event, str) for event in events):
        return events
    return None


def hook_secret_problem(hook: dict[str, Any]) -> str | None:
    """Absent means legacy unsigned; an invalid explicit secret never does."""
    if "secret" not in hook:
        return None
    secret = hook["secret"]
    if (not isinstance(secret, str) or len(secret) != 64
            or any(char not in "0123456789abcdef" for char in secret)):
        return "64 lowercase hex characters; generate with openssl rand -hex 32"
    return None


def hook_problems(hooks: Any) -> list[tuple[str, str, str]]:
    """`webhooks` is optional: a list of {url, events}. Each hook is
    judged on its own, as (setting, what it must be, kind found), so one
    that is wrong does not stop the others (webhooks skips it)."""
    if not isinstance(hooks, list):
        return [("webhooks", "a list of mappings, each with a url and events", found(hooks))]
    wrong: list[tuple[str, str, str]] = []
    for i, hook in enumerate(hooks):
        if not isinstance(hook, dict):
            wrong.append((f"webhooks[{i}]", "a mapping with a url and events", found(hook)))
            continue
        if _text(hook.get("url")) is not None:
            wrong.append((f"webhooks[{i}].url", "a non-empty string", found(hook.get("url"))))
        secret_problem = hook_secret_problem(hook)
        if secret_problem:
            wrong.append((f"webhooks[{i}].secret", secret_problem, found(hook.get("secret"))))
        if hook_events(hook) is None:
            events = hook.get("events")
            wrong.append((
                f"webhooks[{i}].events",
                f"a list of event names, or one of {', '.join(WEBHOOK_EVENTS)} on its own",
                "another string" if isinstance(events, str) else found(events)))
    return wrong


def unsigned_hook_warnings(hooks: Any, where: object) -> list[Problem]:
    """Non-fatal signing advice, once per valid unsigned hook at config checks.

    Keep this separate from value_problems: legacy hooks remain usable.
    Never quote URLs or secrets in config diagnostics.
    """
    if not isinstance(hooks, list):
        return []
    return [Problem(f"webhooks[{i}].secret",
                    f"webhooks[{i}] in {where} is a legacy unsigned webhook. "
                    f"Set webhooks[{i}].secret using openssl rand -hex 32, then enable "
                    "signature verification at the receiver (agent-help WEBHOOKS).")
            for i, hook in enumerate(hooks)
            if isinstance(hook, dict) and "secret" not in hook and not hook_problems([hook])]


def _ip_list_problem(value: Any, example: str) -> str | None:
    must = f"a list of quoted IP addresses, e.g. {example}"
    if not isinstance(value, list):
        return f"{must}, found {found(value)}"
    for item in value:
        try:
            ipaddress.ip_address(item if isinstance(item, str) else "")
        except ValueError:
            return f"{must}, found an entry that is not one"
    return None


def public_addresses_problem(value: Any) -> str | None:
    """`public_addresses` is optional: a list of IP addresses (box_addresses).
    None when it is one, else what it must be and the kind found."""
    return _ip_list_problem(value, '["203.0.113.10", "2001:db8::10"]')


def dns_problem(value: Any) -> str | None:
    """`dns` is optional: {resolvers: [IP, ...]}, the resolvers the DNS
    preflight asks instead of the public ones (dns_preflight). None when it
    is that, else what it must be and the kind found."""
    example = '{resolvers: ["9.9.9.9", "8.8.8.8"]}'
    if not isinstance(value, dict) or set(value) != {"resolvers"}:
        return f"a mapping holding only resolvers, e.g. {example}, found {found(value)}"
    wrong = _ip_list_problem(value["resolvers"], '["9.9.9.9", "8.8.8.8"]')
    if wrong is not None:
        return f"{example}: resolvers must be {wrong}"
    if not value["resolvers"]:
        return f"{example}, found an empty list of resolvers"
    if any(ipaddress.ip_address(a).is_loopback for a in value["resolvers"]):
        return (f"{example}: public resolvers, found a loopback address (this box's own "
                f"cache, not the public view Let's Encrypt sees)")
    return None


V4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")
ALLOWLIST_MIN_PREFIX = {4: 16, 6: 32}   # the shortest prefix an allowlisted range may have
MIN_PREFIX = {4: 8, 6: 16}   # the shortest prefix a trusted range may have
HEADER_NAME = re.compile(r"[A-Za-z0-9]+(-[A-Za-z0-9]+)*")


def cdn_problem(value: Any) -> str | None:
    """`cdn` is optional: {trusted_proxies: [CIDR, ...], client_ip_header: NAME},
    the address ranges of the CDN in front of proxied_hosts and the request
    header it puts the visitor's address in (cdn_trust). Both or neither.
    None when it is that, else what it must be and the kind found."""
    example = '{trusted_proxies: ["198.51.100.0/24", "2001:db8::/32"], client_ip_header: X-Client-IP}'
    if not isinstance(value, dict) or set(value) != {"trusted_proxies", "client_ip_header"}:
        return f"a mapping of trusted_proxies and client_ip_header, e.g. {example}, found {found(value)}"
    ranges, header = value["trusted_proxies"], value["client_ip_header"]
    if not isinstance(ranges, list) or not ranges:
        return f"{example}: trusted_proxies must be a non-empty list of quoted CIDR ranges"
    for item in ranges:
        try:
            network = ipaddress.ip_network(item if isinstance(item, str) else "", strict=False)
        except ValueError:
            return f"{example}: trusted_proxies holds an entry that is not an address range"
        floor = MIN_PREFIX[network.version]
        if network.prefixlen < floor:
            return (f"{example}: trusted_proxies must name the CDN's own ranges; an IPv"
                    f"{network.version} range shorter than /{floor} (such as 0.0.0.0/0 or "
                    f"::/0) would trust nearly every address")
        if network.version == 6 and network.overlaps(V4_MAPPED):
            return (f"{example}: trusted_proxies must name the CDN's own ranges; an IPv6 "
                    f"range that covers IPv4-mapped addresses (::ffff:0:0/96) would trust "
                    f"every IPv4 address")
    if not isinstance(header, str) or not HEADER_NAME.fullmatch(header):
        return f"{example}: client_ip_header must be a header name (letters, digits, hyphens)"
    return None


def crowdsec_problem(value: Any) -> str | None:
    """`crowdsec` is optional: {allowlist: [IP-or-CIDR, ...]}, addresses
    CrowdSec never bans for what it detects on this box (crowdsec_policy). None when it is that, else
    what it must be and the kind found."""
    example = '{allowlist: ["203.0.113.7", "2001:db8::/48"]}'
    if not isinstance(value, dict) or set(value) != {"allowlist"}:
        return f"a mapping holding only allowlist, e.g. {example}, found {found(value)}"
    entries = value["allowlist"]
    if not isinstance(entries, list) or not entries:
        return f"{example}: allowlist must be a non-empty list of quoted addresses or ranges"
    for item in entries:
        if isinstance(item, str) and "%" in item:
            return f"{example}: allowlist entries must not carry an IPv6 zone (%name)"
        try:
            network = ipaddress.ip_network(item if isinstance(item, str) else "", strict=True)
        except ValueError as e:
            if "host bits" in str(e):
                net = ipaddress.ip_network(item, strict=False)
                return (f"{example}: allowlist entry {item!r} has host bits set; "
                        f"the network is {net}, give that or a single address")
            return f"{example}: allowlist holds an entry that is not an address or range"
        floor = ALLOWLIST_MIN_PREFIX[network.version]
        if network.prefixlen < floor:
            return (f"{example}: allowlist must name your own addresses; an IPv{network.version} "
                    f"range shorter than /{floor} would exempt a large part of the internet "
                    f"from bans")
        if network.version == 6 and network.prefixlen == 128 and network.network_address.ipv4_mapped:
            return (f"{example}: {item!r} is an IPv4-mapped IPv6 address; "
                    f"give the IPv4 form: {network.network_address.ipv4_mapped}")
        if network.version == 6 and network.overlaps(V4_MAPPED):
            return (f"{example}: allowlist must name your own addresses; an IPv6 range that "
                    f"covers IPv4-mapped addresses (::ffff:0:0/96) would exempt every IPv4 address")
    return None


TOP_LEVEL: dict[str, Check] = {
    "hostname": _text,
    "ssh_port": _whole_number(1, 65535),
    "backup_remote": _optional_text,
}
# backup_max_age, backup_remote_max_age, backup_remote_lifecycle and
# logging.max_age are checked together by retention_config.
# The optional backup_signing block is checked by backup_signing_config.

# reboot_window is handed to the OS's unattended upgrades as written
# (bootstrap/init-host.sh), which take more forms than HH:MM; boxmunge
# never reads it, so only its type is checked.
BLOCKS: dict[str, dict[str, Check]] = {
    "pushover": {"user_key": _optional_text, "app_token": _optional_text},
    "health": {"check_interval_minutes": _whole_number(1),
               "alert_threshold": _whole_number(1)},
    "reboot": {"auto_reboot": _boolean, "reboot_window": _text},
    "logging": {"docker_max_size": _text, "docker_max_file": _whole_number(1)},  # max_age: retention_config
    "container_updates": {"enabled": _boolean, "strategy": _strategy},
    "security": {},  # cooldown_hours is checked by supply_chain.settings
    "host_patching": {"docker": _docker_mode, "window": _window,
                      "accept_unpatched_docker": _boolean},
}


def value_problems(config: dict[str, Any], where: object) -> list[Problem]:
    """Every setting in `config` (defaults applied) that is not what it
    must be, in the file's documented order."""
    def problem(name: str, value: Any, check: Check) -> list[Problem]:
        wrong = check(value)
        return [] if wrong is None else [Problem(
            name, f"'{name}' in {where} must be {wrong[0]}, found {wrong[1]}")]

    problems: list[Problem] = []
    for name, check in TOP_LEVEL.items():
        problems += problem(name, config[name], check)
    for block_name, keys in BLOCKS.items():
        block = config[block_name]
        if not isinstance(block, dict):
            problems.append(Problem(
                block_name, f"'{block_name}' in {where} must be a mapping of "
                            f"{', '.join(keys)}, found {found(block)}"))
            continue
        for key, check in keys.items():
            problems += problem(f"{block_name}.{key}", block[key], check)
        if block_name == "host_patching" and (wrong := acknowledgement_problem(block)):
            problems.append(Problem("host_patching.docker",
                                    f"'host_patching.docker' in {where}: {wrong}"))
        if block_name == "security":
            wrong = cooldown_problem(block["cooldown_hours"])
            if wrong is not None:
                problems.append(Problem(
                    "security.cooldown_hours", f"'security.cooldown_hours' in {where}: {wrong}"))
    problems += [Problem(name, f"'{name}' in {where} {what}")
                 for name, what in retention_problems(config) + signing_problems(config)]
    if "public_addresses" in config:
        wrong = public_addresses_problem(config["public_addresses"])
        if wrong is not None:
            problems.append(Problem("public_addresses",
                                    f"'public_addresses' in {where} must be {wrong}"))
    if "dns" in config:
        wrong = dns_problem(config["dns"])
        if wrong is not None:
            problems.append(Problem("dns", f"'dns' in {where} must be {wrong}"))
    if "cdn" in config:
        wrong = cdn_problem(config["cdn"])
        if wrong is not None:
            problems.append(Problem("cdn", f"'cdn' in {where} must be {wrong}"))
    if "crowdsec" in config:
        wrong = crowdsec_problem(config["crowdsec"])
        if wrong is not None:
            problems.append(Problem("crowdsec", f"'crowdsec' in {where} must be {wrong}"))
    if "webhooks" in config:
        problems += [Problem(name, f"'{name}' in {where} must be {must_be}, found {kind}")
                     for name, must_be, kind in hook_problems(config["webhooks"])]
    problems += [Problem(name, f"'{name}' in {where} {what}")
                 for name, what in alert_channel_problems(config)]
    return problems


def among(problems: Iterable[Problem], reads: Iterable[str]) -> list[Problem]:
    """The problems in the settings a caller reads. `reads` names settings
    or whole blocks (a list's entries are in it); a block that is no
    mapping is a problem in each of its settings."""
    reads = tuple(reads)

    def read(setting: str) -> bool:
        return any(setting == name or setting.startswith((name + ".", name + "["))
                   or name.startswith(setting + ".") for name in reads)
    return [p for p in problems if read(p.setting)]
