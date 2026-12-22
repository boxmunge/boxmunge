# SPDX-License-Identifier: Apache-2.0
"""What root's boxmunge-docker-patch helper (bootstrap/docker-patch.sh) records
before it starts a deploy-shell `docker-patch --now`: an operational log line
naming sudo's caller, and a notice. The transient unit that runs the patch has
no SUDO_USER, so this runs in the helper, before systemd-run.

Run as: python -I -c '...announce(sys.argv[1])' "$SUDO_USER". The log line is
required (an exception stops the helper before any patch); the notice is sent
best effort and a failed send is logged."""
from __future__ import annotations

import re

from boxmunge.log import log_operation, log_warning
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths

COMPONENT = "docker-patch"
TITLE = "boxmunge: Docker patch started"
BODY = "Docker patch started from the deploy shell; every container restarts."
_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}\$?")


def announce(user: str, paths: BoxPaths | None = None) -> None:
    if not _USER.fullmatch(user):
        raise ValueError(f"SUDO_USER {user!r} is not a user name")
    paths = paths or BoxPaths()
    log_operation(COMPONENT, f"Docker patch --now started from the deploy shell by {user}", paths,
                  detail={"sudo_user": user})
    if not notify(paths, TITLE, BODY, component=COMPONENT, priority=0):
        log_warning(COMPONENT, f"Notice not delivered ({TITLE})", paths)
