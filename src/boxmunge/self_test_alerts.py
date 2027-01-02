# SPDX-License-Identifier: Apache-2.0
"""The self-test's alerts: a failed scheduled run, the same failure a week
later in words that say so, and one notice when a run passes again.

A manual or upgrade-time failure is not alerted (whoever ran it sees it);
any pass sends the notice. An alert counts as sent only when a channel
delivered it."""
from __future__ import annotations

import sys
from collections.abc import Callable

from boxmunge import self_test_record as rec
from boxmunge.alert_channels import channels
from boxmunge.config import load_config
from boxmunge.log import log_error
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line
from boxmunge.state import StateError

COMPONENT = "self-test"
_ABOUT = ("The self-test backs up, wipes and restores a small project built into boxmunge; "
          "your own projects and their backups are not touched by it.")
_FIRST = {rec.RESTORE_FAILED: "Self-test failed: backup or restore",
          rec.COULD_NOT_RUN: "Self-test could not run"}
_AGAIN = {rec.RESTORE_FAILED: "Self-test still failing: backup or restore",
          rec.COULD_NOT_RUN: "Self-test still cannot run"}


def _known(paths: BoxPaths) -> dict:
    """What the operator was told. A record that cannot be read is reported
    and does not hold an alert back: it is then worded as a first one."""
    try:
        return rec.load(paths).get("alerted", {})
    except StateError as e:
        report_record_problem(paths, e)
        return {}


def report_record_problem(paths: BoxPaths, e: Exception) -> None:
    message = (f"the self-test's result could not be kept: {e}. "
               f"Remove {paths.self_test_state} if it is damaged; the next run writes it again")
    print(f"ERROR: {message}", file=sys.stderr)
    log_error(COMPONENT, message, paths)


def alert_failure(paths: BoxPaths, outcome: str, step: str, reason: str) -> bool:
    """Send the alert; whether a channel delivered it."""
    known = _known(paths)
    again = known.get("outcome") == outcome
    since = f" It has failed this way since {known['since'][:10]}." if again else ""
    title = (_AGAIN if again else _FIRST)[outcome]
    body = (f"Step {step}: {line(reason, rec.REASON_LIMIT)}.{since} {_ABOUT} "
            f"Run `boxmunge self-test` to try again now.")
    delivered = notify(paths, title, body, component=COMPONENT, priority=1)
    if delivered:
        keep(paths, lambda: rec.alerted(paths, outcome))
    return delivered


def has_channel(paths: BoxPaths) -> bool:
    """Whether an undelivered alert is worth sending again. Raises ConfigError."""
    return bool(channels(load_config(paths))[0])


def announce_recovery(paths: BoxPaths) -> None:
    known = _known(paths)
    if known and notify(paths, "Self-test passes again",
                        f"The self-test passed. It had been failing since {known['since'][:10]}.",
                        component=COMPONENT):
        keep(paths, lambda: rec.clear_alerted(paths))


def keep(paths: BoxPaths, write: Callable[[], None]) -> None:
    """Write to the record; one that cannot be written is reported."""
    try:
        write()
    except (StateError, OSError) as e:
        report_record_problem(paths, e)
