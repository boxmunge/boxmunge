# SPDX-License-Identifier: Apache-2.0
"""unban <ip>: remove one address's active CrowdSec decisions. Root only
(cscli talks to CrowdSec's local API with root's credentials). CrowdSec's
`decisions delete --ip X` also removes any ban on a RANGE containing X (such as
a /24 from the community blocklist), so a range decision is never lifted
implicitly: unban refuses and names the command to run knowingly."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
from typing import NoReturn

from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths

COMMAND = "unban"
# cscli exits 0 whether or not it deleted anything and reports on stderr.
_DELETED = re.compile(r"(\d+) decision\(s\) deleted")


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


def _cscli(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
    except FileNotFoundError:
        _fail("cscli not found; is CrowdSec installed?")
    except subprocess.TimeoutExpired:
        _fail("cscli timed out after 30 seconds.")


def _range_decisions(ip: str) -> list[str]:
    """The ranges of the active range decisions that contain ip."""
    result = _cscli(["cscli", "decisions", "list", "--ip", ip, "--all", "-o", "json"])
    if result.returncode != 0:
        _fail(f"cscli failed (exit {result.returncode}): "
              f"{(result.stderr or result.stdout).strip() or '(no output)'}")
    try:
        alerts = json.loads(result.stdout.strip() or "null") or []
        return sorted({d["value"] for a in alerts for d in a.get("decisions") or []
                       if str(d.get("scope")).lower() == "range"})
    except (ValueError, TypeError, KeyError, AttributeError):
        _fail(f"unrecognised cscli output: {result.stdout.strip()[:200] or '(none)'}")


def cmd_unban(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=1)
    if not running_as_root():
        _fail(f"{COMMAND} talks to CrowdSec as root. Run: "
              f"sudo boxmunge-server {COMMAND} {parsed.positional[0]}")
    ip = _single_address(parsed.positional[0])
    ranges = _range_decisions(ip)
    if ranges:
        _fail(f"{ip} is covered by {len(ranges)} range ban(s), which unban will not lift "
              f"(it would unban every address in the range):\n"
              + "\n".join(f"  {r}: sudo cscli decisions delete --range {r}" for r in ranges)
              + "\nRun the command above only if you mean to lift the whole range.")
    result = _cscli(["cscli", "decisions", "delete", "--ip", ip])
    output = (result.stderr or "").strip()
    if result.returncode != 0:
        _fail(f"cscli failed (exit {result.returncode}): "
              f"{output or result.stdout.strip() or '(no output)'}")
    match = _DELETED.search(result.stderr or "")
    if match is None:
        shown = "; ".join(x for x in (output, result.stdout.strip()) if x)
        _fail(f"unrecognised cscli output: {shown or '(none)'}")
    removed = int(match.group(1))
    if removed == 0:
        _fail(f"No active CrowdSec decision for {ip}.")
    message = f"Unbanned {ip}: {removed} decision(s) removed."
    log_operation(COMMAND, message, BoxPaths())
    print(message)
