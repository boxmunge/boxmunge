# SPDX-License-Identifier: Apache-2.0
"""Health check: is CrowdSec waiting on its servers, or stopped restarting?

Warns while install.sh's hub step has steps pending (crowdsec_online: CrowdSec's
servers refused or could not be reached, and boxmunge waits before asking
again), and while crowdsec.service is failed or waiting to restart after a
crash (its growing restart delay: bootstrap/crowdsec-acquis.sh). The unit's state is
anyone's to read; the record is root's alone, so run as deploy only the unit
is checked. Warns, never errors: nothing here is a reason to roll an upgrade
back.
"""
from __future__ import annotations

import subprocess
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge import crowdsec_online as online
from boxmunge.crowdsec_online_run import capi_deferred
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks.hardening import _run
from boxmunge.health_checks.host_defences import _cscli_installed
from boxmunge.root_record import RecordError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "crowdsec-online"
_RESET = ("`sudo journalctl -u crowdsec` says why it failed; once fixed, the supervisor user "
          "runs `sudo systemctl restart crowdsec`")


def _unit_problem(run=_run) -> str | None:
    try:
        shown = run(["systemctl", "show", "-p", "ActiveState", "-p", "SubState", "-p", "Result",
                     "-p", "NRestarts", "crowdsec"], timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"`systemctl show crowdsec` could not run ({e})"
    props = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
    if shown.returncode != 0 or "ActiveState" not in props:
        return f"`systemctl show crowdsec` did not give its state ({shown.stdout.strip()!r})"
    if props["ActiveState"] == "failed":
        return (f"crowdsec.service failed ({props.get('Result') or 'unknown'}), so nothing "
                f"detects attacks until it runs. {_RESET}")
    if props.get("SubState") == "auto-restart":
        return ("crowdsec.service crashed and is waiting to be started again; after "
                f"{props.get('NRestarts') or '?'} automatic restart(s) systemd waits longer each "
                "time, up to 1 hour, and never stops trying. `sudo journalctl -u crowdsec` says "
                f"why; {_RESET.split('; ', 1)[1]}")
    return None


def _when(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _pending_detail(state: online.Degraded, pending: tuple[str, ...], now: datetime) -> str:
    todo = ", ".join(online.describe(s) for s in pending) or "not known"
    if state.error_class == online.UNREADABLE:
        why = f"boxmunge's record of an earlier failure cannot be read ({state.detail})"
    else:
        why = f"the last attempt, {_when(state.last_attempt_at)}, failed ({state.error_class}: " \
              f"{state.detail})"
    when = (f"after {_when(state.next_attempt_at)}" if state.waiting(now)
            else "now (the wait is over)")
    return (f"CrowdSec steps pending: {todo}; {why}. CrowdSec keeps running on the rules "
            f"already installed. The next install.sh run {when} tries again: the supervisor "
            f"user re-runs the installer, or an upgrade does it; asking CrowdSec's servers "
            f"sooner may make their block last longer (CrowdSec's own guidance)")


def check_crowdsec_online(paths: BoxPaths, *, run=_run, now: datetime | None = None) -> HealthCheck:
    if not _cscli_installed():
        return HealthCheck(NAME, "skip", "CrowdSec is not installed (--no-crowdsec)")
    now = now or datetime.now(timezone.utc)
    unit = _unit_problem(run)
    problems = [unit] if unit else []
    try:
        state = online.read(paths)
    except PermissionError:
        if problems:
            return HealthCheck(NAME, "warn", problems[0])
        return HealthCheck(NAME, "skip", "crowdsec.service is not failed; whether CrowdSec "
                                         "steps are pending needs root (sudo boxmunge-server "
                                         "health)")
    except RecordError as e:
        problems.append(f"the record of CrowdSec's pending steps cannot be trusted ({e})")
        state = None
    deferred = capi_deferred()
    if state is not None:
        state = online.reanchored(state, now) or state   # as the next run will see it
        # A registration pending in the record is moot once the placeholder is gone.
        pending = tuple(s for s in state.pending if s != online.CAPI_REGISTER or deferred)
        if pending or state.error_class == online.UNREADABLE:
            problems.append(_pending_detail(state, pending, now))
    elif deferred:
        problems.append("CrowdSec is not registered with its central API (no community "
                        "blocklist, nothing shared) and no attempt is recorded: the hub step "
                        "registers it on the next install.sh run (the supervisor user re-runs "
                        "the installer, or an upgrade does it)")
    if problems:
        return HealthCheck(NAME, "warn", "; ".join(problems))
    return HealthCheck(NAME, "ok", "nothing pending from CrowdSec's servers; crowdsec.service "
                                   "is not failed")
