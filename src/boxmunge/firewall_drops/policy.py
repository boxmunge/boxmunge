# SPDX-License-Identifier: Apache-2.0
"""UFW's default deny: the filter tables' base-chain policy counters (root only).

UFW's default deny is the policy of the `filter` tables' INPUT and FORWARD
chains (`policy drop`), not a rule. nft's JSON carries no counter for a
base chain's policy on iptables-nft's tables (iptables-nft keeps it in the
chain's userdata), but `iptables-save -c` and `ip6tables-save -c` print it
on the chain's header line: `:INPUT DROP [packets:bytes]`.

Only the `*filter` table's INPUT and FORWARD chains count, and only while
their policy is DROP (an ACCEPT policy drops nothing; REJECT is never a
policy). Each counts as one more `ufw` rule, keyed `<family>/filter/<chain>/policy`.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from boxmunge.firewall_drops import nft
from boxmunge.firewall_drops.nft import NftError
from boxmunge.traffic_shield import TOO_LARGE, UNEXPECTED, UNREADABLE

TOOLS = (("ip", "iptables-save"), ("ip6", "ip6tables-save"))
CHAINS = frozenset({"INPUT", "FORWARD"})
OUTPUT_CAP = 4 << 20
_HEADER = re.compile(r":(\S+) (\S+) \[(\d+):(\d+)\]")


def read() -> dict[str, tuple[int, int]]:
    """Each family's counted policy drops: key -> (packets, bytes). Raises
    NftError (its stable reason, and the detail) when a tool is missing,
    fails or prints something else."""
    counted: dict[str, tuple[int, int]] = {}
    for family, tool in TOOLS:
        counted.update(parse(_save(tool), family))
    return counted


def _save(tool: str) -> str:
    from boxmunge.bounded_run import OutputBudgetExceeded, OutputError, run_bounded
    binary = shutil.which(tool, path=nft.PATH)   # nft's: one fixed PATH for both
    if binary is None:
        raise NftError(UNREADABLE, f"{tool} is not installed")
    try:
        result = run_bounded([binary, "-c"], timeout=nft.TIMEOUT, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             keep=OUTPUT_CAP, budget=OUTPUT_CAP)
    except OutputBudgetExceeded as e:
        raise NftError(TOO_LARGE, f"{tool} -c printed more than {OUTPUT_CAP} bytes") from e
    except (OutputError, subprocess.TimeoutExpired, OSError) as e:
        raise NftError(UNREADABLE, f"{tool} -c: {e}") from e
    if result.returncode != 0:
        raise NftError(UNREADABLE, f"{tool} -c exited {result.returncode}: "
                                   f"{(result.stderr or '').strip()[-300:]}")
    return result.stdout


def parse(text: str, family: str) -> dict[str, tuple[int, int]]:
    """`<family>tables-save -c` output -> the filter table's DROP policy
    counters of INPUT and FORWARD. Raises NftError(UNEXPECTED) for a chain
    header in the filter table that does not parse."""
    counted: dict[str, tuple[int, int]] = {}
    table = None
    for line in text.splitlines():
        if line.startswith("*"):
            table = line[1:].strip()
        elif line.startswith("COMMIT"):
            table = None
        elif table == "filter" and line.startswith(":"):
            match = _HEADER.fullmatch(line.strip())
            if match is None:
                raise NftError(UNEXPECTED, f"{family} filter chain header does not parse: {line[:120]!r}")
            chain, verdict, packets, octets = match.groups()
            if chain in CHAINS and verdict == "DROP":
                counted[f"{family}/filter/{chain}/policy"] = (int(packets), int(octets))
    return counted
