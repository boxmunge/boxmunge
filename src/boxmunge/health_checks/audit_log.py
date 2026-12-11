# SPDX-License-Identifier: Apache-2.0
"""Health check: is the action audit log there, a plain file, append-only?

An error, on purpose, when the log is missing (every audited call is then
refused) or has lost the append-only attribute on a host that can set it:
install sets both, so either means a platform control is off and probation
rolling an upgrade back over it is right. A host recorded as unable to set
the attribute (api.audit_seal) warns instead, so it can still upgrade, and
so does a rotation in progress, which switches to a new log for a moment.
Those records are root's, in upgrade-root/: run as deploy, a log that is not
sealed is reported as needing root (run_guarded's skip). Run as root, logs/
left closed by a root seal or rotation that was killed
(api.audit_seal.logs_closed) is given back, when no seal or rotation is
running, and reported as a warning: until then deploy could write nothing
there, the audit log included.
"""
from __future__ import annotations

import os
import json
import time
from datetime import datetime
from typing import TYPE_CHECKING

from boxmunge.api.audit_seal import (
    SealError, is_append_only, open_log, read_unsupported, recover_left_closed,
    rotation_in_progress,
)
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.fs_walk import running_as_root

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "audit-log"
RECREATE = "recreate as root: boxmunge-server _audit-seal"
SET_AGAIN = "set it again as root: boxmunge-server _audit-seal"
ROTATING = HealthCheck(NAME, "warn", "rotation in progress: the monthly rotation is switching "
                       "to a new log for a moment; run `health` again")


def _unless_rotating(paths: BoxPaths, detail: str) -> HealthCheck:
    return ROTATING if rotation_in_progress(paths) else HealthCheck(NAME, "error", detail)


def check_audit_log(paths: BoxPaths) -> HealthCheck:
    if running_as_root():
        try:
            recovered = recover_left_closed(paths)
        except SealError as e:
            return HealthCheck(NAME, "error", f"{paths.logs} may have been left closed by an audit "
                               f"log seal or rotation that stopped, and {e}; {RECREATE}")
        if recovered:
            found = _check(paths)
            if found.status == "ok":
                return HealthCheck(NAME, "warn", f"{paths.logs} had been left closed to deploy "
                                   f"by an audit log seal or rotation that stopped, refusing "
                                   f"every audited action; health gave it back its owner and "
                                   f"mode")
            return found
    return _check(paths)


def _check(paths: BoxPaths) -> HealthCheck:
    try:
        fd = open_log(paths.audit_log)
    except FileNotFoundError:
        return _unless_rotating(paths, f"{paths.audit_log} is missing, so every audited "
                                f"action is refused; {RECREATE}")
    except SealError as e:
        return _unless_rotating(paths, f"{e}; {RECREATE}")
    try:
        try:
            if is_append_only(fd):
                warning = _capacity(fd)
                return HealthCheck(NAME, "warn", warning) if warning else HealthCheck(NAME, "ok", "append-only")
            unreadable = ""
        except OSError as e:
            unreadable = f" (its attributes cannot be read: {e})"
    finally:
        os.close(fd)
    if rotation_in_progress(paths):
        return ROTATING
    try:
        reason = read_unsupported(paths)
    except SealError as e:
        return HealthCheck(NAME, "error", f"{paths.audit_log} is not append-only, and {e}")
    if reason is not None:
        return HealthCheck(NAME, "warn", f"not append-only: this host cannot set the attribute "
                           f"({reason}), so deploy can rewrite the audit log on this host")
    return HealthCheck(NAME, "error", f"{paths.audit_log} is not append-only{unreadable}; "
                       f"{SET_AGAIN}")


def _capacity(fd):
    space = os.fstatvfs(fd)
    free = space.f_bavail * space.f_frsize
    if free < max(512 * 1024 * 1024, space.f_blocks * space.f_frsize * .05):
        return "Low free space for logs; inspect retention and free disk space over SSH."
    size = os.fstat(fd).st_size
    window = 1024 * 1024
    if size < window:
        return None
    os.lseek(fd, size - window, os.SEEK_SET)
    tail = os.read(fd, window).splitlines()[1:]
    for line in tail[:4]:
        try:
            timestamp = datetime.fromisoformat(json.loads(line)["ts"].replace("Z", "+00:00")).timestamp()
        except (ValueError, KeyError, TypeError):
            continue
        if 0 <= time.time() - timestamp < 60:
            return "Fast action log growth (over 1 MiB in a minute); inspect API clients and log retention over SSH."
        break
    return None
