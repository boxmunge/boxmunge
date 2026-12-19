# SPDX-License-Identifier: Apache-2.0
"""nftables' drop counters, per source and per rule (root only).

`nft -j -t list ruleset` (-t: no set elements, so CrowdSec's thousands of
banned addresses are never printed) lists every rule with its expressions.
A rule counts when it has an anonymous counter and its verdict is drop or
reject (native, or an xtables DROP/REJECT target from iptables-nft):

- `ufw`: rules in UFW's chains (`ufw-*`, `ufw6-*`) of the `ip filter` and
  `ip6 filter` tables (UFW on Debian 13 is iptables-nft): the invalid
  packets, the deny, limit and not-local rules, and UFW's default deny,
  which UFW reaches through its `ufw-skip-to-policy-*` rules. Only a drop by
  a base chain's own policy, outside UFW's chains, carries no counter and is
  not counted.
- `crowdsec`: the input and forward rules of the `ip crowdsec` and `ip6
  crowdsec6` tables (bootstrap/crowdsec-firewall.sh), which drop CrowdSec's
  bans. The bouncer itself is set-only and has no rule of its own.

Docker's and anything else's drops are left out.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

from boxmunge.firewall_drops import NO_BOUNCER_TABLES, NO_UFW
from boxmunge.health_checks.host_defences import BAN_TABLES
from boxmunge.traffic_shield import TOO_LARGE, UNEXPECTED, UNREADABLE

TIMEOUT = 10
MAX_BYTES = 16 << 20
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
COMMAND = ("-j", "-t", "list", "ruleset")
UFW_TABLES = frozenset({("ip", "filter"), ("ip6", "filter")})
CROWDSEC_TABLES = frozenset((family, table) for family, table, _set in BAN_TABLES)
_VERDICTS = frozenset({"drop", "reject"})
_XT_VERDICTS = frozenset({"DROP", "REJECT"})


class NftError(Exception):
    """nft could not be read: `reason` is stable, the message is the detail."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason


@dataclass(frozen=True)
class Counters:
    """One source's counted rules: rule key -> (packets, bytes); or the
    stable reason the source is not there."""
    rules: dict[str, tuple[int, int]]
    missing: str | None = None


def read() -> dict[str, Counters]:
    """Each source's counters from the running ruleset. Raises NftError."""
    from boxmunge.bounded_run import OutputBudgetExceeded, OutputError, run_bounded
    binary = shutil.which("nft", path=PATH)
    if binary is None:
        raise NftError(UNREADABLE, "nft is not installed")
    cmd = [binary, *COMMAND]
    try:
        result = run_bounded(cmd, timeout=TIMEOUT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, keep=MAX_BYTES, budget=MAX_BYTES)
    except OutputBudgetExceeded as e:
        raise NftError(TOO_LARGE, f"nft {' '.join(COMMAND)} printed more than {MAX_BYTES} bytes") from e
    except (OutputError, subprocess.TimeoutExpired, OSError) as e:
        raise NftError(UNREADABLE, f"nft {' '.join(COMMAND)}: {e}") from e
    if result.returncode != 0:
        raise NftError(UNREADABLE, f"nft {' '.join(COMMAND)} exited {result.returncode}: "
                                   f"{(result.stderr or '').strip()[-300:]}")
    try:
        return parse(json.loads(result.stdout))
    except ValueError as e:
        raise NftError(UNEXPECTED, f"nft {' '.join(COMMAND)}: {e}") from e


def parse(doc: Any) -> dict[str, Counters]:
    """`nft -j list ruleset` output -> each source's counters. ValueError
    for another shape."""
    if not isinstance(doc, dict) or not isinstance(doc.get("nftables"), list):
        raise ValueError("expected {\"nftables\": [...]}")
    items = [i for i in doc["nftables"] if isinstance(i, dict)]
    tables = {(t.get("family"), t.get("name")) for t in (i.get("table") for i in items) if isinstance(t, dict)}
    ufw_chains = {(c.get("family"), c.get("table"), c.get("name"))
                  for c in (i.get("chain") for i in items) if isinstance(c, dict) and _is_ufw(c)}
    counted: dict[str, dict[str, tuple[int, int]]] = {"ufw": {}, "crowdsec": {}}
    for rule in (i.get("rule") for i in items):
        if not isinstance(rule, dict):
            continue
        where = (rule.get("family"), rule.get("table"), rule.get("chain"))
        if where in ufw_chains:
            source = "ufw"
        elif where[:2] in CROWDSEC_TABLES:
            source = "crowdsec"
        else:
            continue
        found = _drop_counter(rule.get("expr"))
        if found is not None:
            counted[source][_key(rule)] = found
    return {
        "ufw": Counters(counted["ufw"], None if ufw_chains else NO_UFW),
        "crowdsec": Counters(counted["crowdsec"],
                             None if CROWDSEC_TABLES <= tables else NO_BOUNCER_TABLES),
    }


def _is_ufw(chain: dict[str, Any]) -> bool:
    name = chain.get("name")
    return ((chain.get("family"), chain.get("table")) in UFW_TABLES and isinstance(name, str)
            and name.startswith(("ufw-", "ufw6-")))


def _key(rule: dict[str, Any]) -> str:
    handle = rule.get("handle")
    if not isinstance(handle, int) or isinstance(handle, bool):
        raise ValueError("a rule without an integer handle")
    return f"{rule['family']}/{rule['table']}/{rule['chain']}/{handle}"


def _drop_counter(expr: Any) -> tuple[int, int] | None:
    """(packets, bytes) of a rule that counts and then drops or rejects."""
    if not isinstance(expr, list):
        raise ValueError("a rule whose expr is not a list")
    counter, verdict = None, False
    for e in expr:
        if not isinstance(e, dict) or len(e) != 1:
            continue
        (kind, value), = e.items()
        if kind == "counter" and isinstance(value, dict):   # a named counter is a str: not ours
            packets, octets = value.get("packets"), value.get("bytes")
            if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in (packets, octets)):
                raise ValueError("a counter without non-negative packets and bytes")
            counter = (packets, octets)
        elif kind in _VERDICTS:
            verdict = True
        elif kind == "xt" and isinstance(value, dict) and value.get("type") == "target" \
                and value.get("name") in _XT_VERDICTS:
            verdict = True
    return counter if verdict else None
