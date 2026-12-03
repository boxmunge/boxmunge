# SPDX-License-Identifier: Apache-2.0
"""unban <ip>: remove one address's active CrowdSec decisions. Root only
(cscli talks to CrowdSec's local API with root's credentials). Touches only
the address given."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys

from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths

COMMAND = "unban"
# cscli exits 0 whether or not it deleted anything and reports on stderr.
_DELETED = re.compile(r"(\d+) decision\(s\) deleted")


def _fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def _single_address(text: str) -> str:
    if "%" in text:
        _fail(f"{text!r} is not a single IP address (zones are not accepted).")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        _fail(f"{text!r} is not a single IP address (ranges are not accepted).")
        raise  # unreachable: _fail exits


def cmd_unban(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=1)
    if not running_as_root():
        _fail(f"{COMMAND} talks to CrowdSec as root. Run: "
              f"sudo boxmunge-server {COMMAND} {parsed.positional[0]}")
    ip = _single_address(parsed.positional[0])
    try:
        result = subprocess.run(
            ["cscli", "decisions", "delete", "--ip", ip],
            capture_output=True, text=True, check=False, timeout=30,
        )
    except FileNotFoundError:
        _fail("cscli not found; is CrowdSec installed?")
    except subprocess.TimeoutExpired:
        _fail("cscli timed out after 30 seconds.")
    output = (result.stderr or "").strip()
    if result.returncode != 0:
        _fail(f"cscli failed: {output or result.stdout.strip()}")
    match = _DELETED.search(result.stderr or "")
    if match is None:
        _fail(f"unrecognised cscli output: {output or '(none)'}")
    removed = int(match.group(1))
    if removed == 0:
        _fail(f"No active CrowdSec decision for {ip}.")
    message = f"Unbanned {ip}: {removed} decision(s) removed."
    log_operation(COMMAND, message, BoxPaths())
    print(message)
