# SPDX-License-Identifier: Apache-2.0
"""One address's active CrowdSec decisions (bans): list and delete, through cscli.

CrowdSec's `decisions delete --ip X` also removes any ban on a RANGE containing
X (such as a /24 from the community blocklist), so callers ask `range_decisions`
first and never lift a range implicitly."""
from __future__ import annotations

import json
import re
import subprocess

# cscli exits 0 whether or not it deleted anything and reports on stderr.
_DELETED = re.compile(r"(\d+) decision\(s\) deleted")


class DecisionError(Exception):
    """cscli could not list or delete decisions; the message says why."""


def _cscli(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
    except FileNotFoundError as e:
        raise DecisionError("cscli not found; is CrowdSec installed?") from e
    except subprocess.TimeoutExpired as e:
        raise DecisionError("cscli timed out after 30 seconds.") from e


def range_decisions(ip: str) -> list[str]:
    """The ranges of the active range decisions that contain ip."""
    result = _cscli(["cscli", "decisions", "list", "--ip", ip, "--all", "-o", "json"])
    if result.returncode != 0:
        raise DecisionError(f"cscli failed (exit {result.returncode}): "
                            f"{(result.stderr or result.stdout).strip() or '(no output)'}")
    try:
        alerts = json.loads(result.stdout.strip() or "null") or []
        return sorted({d["value"] for a in alerts for d in a.get("decisions") or []
                       if str(d.get("scope")).lower() == "range"})
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        raise DecisionError(
            f"unrecognised cscli output: {result.stdout.strip()[:200] or '(none)'}") from e


def delete_decisions(ip: str) -> int:
    """Delete the decisions that match ip (ranges containing it too). How many."""
    result = _cscli(["cscli", "decisions", "delete", "--ip", ip])
    output = (result.stderr or "").strip()
    if result.returncode != 0:
        raise DecisionError(f"cscli failed (exit {result.returncode}): "
                            f"{output or result.stdout.strip() or '(no output)'}")
    match = _DELETED.search(result.stderr or "")
    if match is None:
        shown = "; ".join(x for x in (output, result.stdout.strip()) if x)
        raise DecisionError(f"unrecognised cscli output: {shown or '(none)'}")
    return int(match.group(1))
