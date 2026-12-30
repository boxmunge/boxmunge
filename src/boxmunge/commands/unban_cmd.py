# SPDX-License-Identifier: Apache-2.0
"""unban <ip>: remove one address's active CrowdSec decisions. Root only
(cscli talks to CrowdSec's local API with root's credentials). CrowdSec's
`decisions delete --ip X` also removes any ban on a RANGE containing X (such as
a /24 from the community blocklist), so a range decision is never lifted
implicitly: unban refuses and names the command to run knowingly."""
from __future__ import annotations

import ipaddress
import sys
from typing import NoReturn

from boxmunge.crowdsec_decisions import DecisionError, delete_decisions, range_decisions
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths

COMMAND = "unban"


def _fail(message: str) -> NoReturn:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def _single_address(text: str) -> str:
    try:
        if "%" in text:
            raise ValueError
        addr = ipaddress.ip_address(text)
    except ValueError:
        hint = " (ranges are not accepted)" if "/" in text else ""
        _fail(f"{text!r} is not a valid single IP address{hint}.")
    if addr.version == 6 and addr.ipv4_mapped:
        _fail(f"{text!r} is an IPv4-mapped IPv6 address; give the IPv4 form: {addr.ipv4_mapped}")
    return str(addr)


def cmd_unban(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=1)
    if not running_as_root():
        _fail(f"{COMMAND} talks to CrowdSec as root. Run: "
              f"sudo boxmunge-server {COMMAND} {parsed.positional[0]}")
    ip = _single_address(parsed.positional[0])
    try:
        ranges = range_decisions(ip)
        if ranges:
            _fail(f"{ip} is covered by {len(ranges)} range ban(s), which unban will not lift "
                  f"(it would unban every address in the range):\n"
                  + "\n".join(f"  {r}: sudo cscli decisions delete --range {r}" for r in ranges)
                  + "\nRun the command above only if you mean to lift the whole range.")
        removed = delete_decisions(ip)
    except DecisionError as e:
        _fail(str(e))
    if removed == 0:
        _fail(f"No active CrowdSec decision for {ip}.")
    message = f"Unbanned {ip}: {removed} decision(s) removed."
    log_operation(COMMAND, message, BoxPaths())
    print(message)
