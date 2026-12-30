# SPDX-License-Identifier: Apache-2.0
"""One address's active CrowdSec decisions (bans): list and delete, through cscli.

CrowdSec's `decisions delete --ip X` also removes any ban on a RANGE containing
X (such as a /24 from the community blocklist), so callers ask `range_decisions`
first and never lift a range implicitly."""
from __future__ import annotations

import json
import re
import subprocess
import time
from typing import Callable

# cscli exits 0 whether or not it deleted anything and reports on stderr.
_DELETED = re.compile(r"(\d+) decision\(s\) deleted")
PROBE_IP = "192.0.2.1"   # a documentation address: only whether the API answers matters
POLL, STEADY = 2.0, 3
WAIT = 75.0   # seconds a reload may take in all


class DecisionError(Exception):
    """cscli could not list or delete decisions; the message says why."""


def _cscli(argv: list[str], timeout: float = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False, timeout=timeout)
    except FileNotFoundError as e:
        raise DecisionError("cscli not found; is CrowdSec installed?") from e
    except subprocess.TimeoutExpired as e:
        raise DecisionError(f"cscli timed out after {timeout:.0f} seconds.") from e


def _active(ip: str, timeout: float = 30) -> list[dict]:
    """The active decisions on ip, those on a range containing it too."""
    result = _cscli(["cscli", "decisions", "list", "--ip", ip, "--all", "-o", "json"], timeout)
    if result.returncode != 0:
        raise DecisionError(f"cscli failed (exit {result.returncode}): "
                            f"{(result.stderr or result.stdout).strip() or '(no output)'}")
    try:
        alerts = json.loads(result.stdout.strip() or "null") or []
        found = [d for a in alerts for d in a.get("decisions") or []]
        if not all(isinstance(d["value"], str) for d in found):
            raise ValueError
        return found
    except (ValueError, TypeError, KeyError, AttributeError) as e:
        raise DecisionError(
            f"unrecognised cscli output: {result.stdout.strip()[:200] or '(none)'}") from e


def range_decisions(ip: str) -> list[str]:
    """The ranges of the active range decisions that contain ip."""
    return sorted({d["value"] for d in _active(ip) if str(d.get("scope")).lower() == "range"})


def banned(ip: str) -> bool:
    """Whether any decision on ip, or on a range containing it, is active."""
    return bool(_active(ip))


def stopped() -> bool:
    """Whether crowdsec.service is stopped, as an operator leaves it. A failed
    one, or one waiting to be started again after a crash, is not."""
    try:
        result = subprocess.run(["systemctl", "is-active", "crowdsec"], capture_output=True,
                                text=True, check=False, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise DecisionError(f"cannot tell whether CrowdSec is running: {e}") from e
    return result.stdout.strip() == "inactive"


def wait_for_api(*, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
    """Wait until CrowdSec answers again after a reload. `systemctl reload` only
    sends a signal: the old engine answers for a moment, then the API is gone for
    some seconds while the new one starts. So one answer proves nothing; STEADY
    answers in a row, POLL seconds apart, are taken as the new engine's. Gives up
    WAIT seconds after it began, however slow each answer is."""
    steady, last, deadline = 0, "too slow to tell", clock() + WAIT
    while (left := deadline - clock() - POLL) > 0:
        sleep(POLL)
        try:
            _active(PROBE_IP, min(10, left))
            steady += 1
        except DecisionError as e:
            steady, last = 0, str(e)
        if steady == STEADY:
            return
    raise DecisionError(f"CrowdSec did not come back within {WAIT:.0f} seconds of a reload "
                        f"({last}); "
                        f"'sudo journalctl -u crowdsec' says why")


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
