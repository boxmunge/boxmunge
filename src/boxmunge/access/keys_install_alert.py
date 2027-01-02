# SPDX-License-Identifier: Apache-2.0
"""The alert for an unattended upgrade that stops at deploy's keys (keys_install).

The upgrade shim in memory can be the previous release's, which reports only
the installer's exit code. This runs from the release being installed, so the
owner is told why the upgrade stopped, and how to go on. Best effort: whatever
goes wrong here is one printed line; the installer's own error is unchanged.
"""
from __future__ import annotations

import os
import re
import sys
import threading
from datetime import datetime, timezone

from boxmunge.config import load_config

SEND_SECONDS = 30.0
# A public key's base64 body. Reason texts hold a line number, type or fingerprint, never this.
_BLOB = re.compile(r"((?:ssh|ecdsa|sk)-[\w@.-]+)\s+[A-Za-z0-9+/=]{20,}")


def _at_terminal() -> bool:
    """Whether what this prints reaches a terminal that is still open. The shim gives the
    run a file as stderr and names its caller's terminal (detach_from_caller); a shim from
    before 0.14.1 names none, and then the alert is sent."""
    if sys.stderr.isatty():
        return True
    try:
        fd = os.open(os.environ["BM_CALLER_TTY"], os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    except (KeyError, OSError):
        return False
    try:
        return os.isatty(fd)
    finally:
        os.close(fd)


def unattended() -> bool:
    """Under the upgrade shim with nobody reading: a person at a terminal sees the error."""
    return os.environ.get("FROM_UPGRADE_SHIM") == "1" and not _at_terminal()


def message(version: str, reason: str) -> str:
    reason = _BLOB.sub(r"\1 [key left out]", reason)
    return (f"The upgrade to {version} stopped before anything was switched over: deploy's SSH keys could not "
            f"be enrolled. {reason}\n\nFix that, then run "
            f"upgrade --clear-blocklist {version}, then upgrade, from the deploy shell.")


def _send(paths, reason: str) -> bool | None:
    """True when a channel took it, None when no channel is configured."""
    from boxmunge.alert_channels import channels
    from boxmunge.alert_channels.send import Alert, deliver
    from boxmunge.version import get_release_semver

    config = load_config(paths)
    usable = channels(config)[0]
    if not usable:
        return None
    version = get_release_semver()
    alert = Alert(box=str(config["hostname"]), title=f"Upgrade to {version} stopped", message=message(version, reason),
                  priority=1, component="upgrade", time=datetime.now(timezone.utc))
    return any(o.delivered for o in deliver(paths, usable, alert))


def alert_stop(paths, reason: str, *, send=_send, seconds: float | None = None) -> None:
    """Send the alert, if unattended; never raises, never waits longer than `seconds`."""
    if not unattended():
        return
    seconds = SEND_SECONDS if seconds is None else seconds
    result: list = []

    def run() -> None:
        try:
            result.append(send(paths, reason))
        except Exception as exc:  # noqa: BLE001 -- best effort: said below, the installer's error stands
            result.append(type(exc).__name__)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    if not result:
        problem = f"it was not sent within {seconds:g} seconds"
    elif result[0] is True:
        return
    elif result[0] is None:
        problem = "no alert channel is configured"
    elif result[0] is False:
        problem = "no channel took it"
    else:
        problem = f"it could not be sent ({result[0]})"
    print(f"WARNING: the owner could not be alerted that this upgrade stopped: {problem}.", file=sys.stderr)
