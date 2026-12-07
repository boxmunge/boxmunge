# SPDX-License-Identifier: Apache-2.0
"""_kev-prime: fetch the known-exploited catalog once at install, so the first
deploy on a fresh box is not refused for want of one (issue #377).

install.sh runs it, as root, after the install (and on an upgrade, once the
new release's code is in place). It is the KEV watch's own refresh
(cve.kev_refresh.refresh_kev: the configured sources, the same trust checks),
run only when the cached catalog is not usable, so it is silent on a box that
has one. A fetch that fails is a warning and exit 0: an install never depends
on the network, and the KEV watch retries within about 30 minutes.
"""
from __future__ import annotations

import signal
import sys
from datetime import datetime, timezone

from boxmunge.commands.argv import parse_args
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_refresh import refresh_kev
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_operation, log_warning
from boxmunge.paths import BoxPaths

COMMAND = "_kev-prime"
COMPONENT = "kev-prime"
# The whole priming, all sources: an install must not hang on a slow feed.
DEADLINE_SECONDS = 25


class _Deadline(Exception):
    pass


def _on_alarm(signum, frame):
    raise _Deadline


def _refresh_within_deadline(paths: BoxPaths) -> str | None:
    """Refresh the catalog; None on success, else why it was not fetched."""
    previous = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(DEADLINE_SECONDS)
    try:
        refresh = refresh_kev(paths, nightly=False)
    except _Deadline:
        return f"no answer within {DEADLINE_SECONDS}s"
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    if refresh.source is not None:
        return None
    return "; ".join(f.line() for f in refresh.failures) or "no source answered"


def cmd_kev_prime(args: list[str]) -> None:
    parse_args(COMMAND, args)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes the KEV catalog. Run: sudo boxmunge-server {COMMAND}",
              file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    if load_kev(paths).stale_reason(datetime.now(timezone.utc).date()) is None:
        return
    why = _refresh_within_deadline(paths)
    if why is None:
        log_operation(COMPONENT, "KEV catalog fetched at install", paths)
        print("KEV catalog fetched.")
        return
    message = ("could not fetch the KEV catalog now; the first deploy will say how, "
               f"or kev-watch retries within ~30 minutes ({why})")
    log_warning(COMPONENT, message, paths)
    print(f"WARNING: {message}", file=sys.stderr)
