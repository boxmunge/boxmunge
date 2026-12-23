# SPDX-License-Identifier: Apache-2.0
"""The weekly self-test (boxmunge-self-test.timer) and root's five-minute
tidy-up after a run that was killed.

Each attempt holds upgrade.lock, so no upgrade starts under it: auto-update
waits for it, and a manual upgrade says one is in progress. The lock is let
go between attempts. The run is skipped, and the reason recorded, while an
upgrade holds the lock or is in probation (a restore ends probation, which
is not this run's to do), while a user-namespace migration is open, and
when a shutdown is scheduled within the time a run can take.

Only a run that could not get as far as judging the backup is tried again.

A run the service's time limit stopped cannot tell that from `systemctl stop`
or a shutdown: each is a SIGTERM. The health tick sends its alert, from
systemd's result for that start of the service.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from boxmunge import self_test_alerts as alerts
from boxmunge import self_test_record as rec
from boxmunge.commands import self_test_cmd
from boxmunge.config import ConfigError, weekly_self_test_enabled
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.fs_walk import running_as_root
from boxmunge.host_config_alert import load_for_job
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.upgrade_state import UpgradeInProgress, UpgradeStateError, upgrade_lock
from boxmunge.userns.marker import migration_in_progress

COMPONENT = alerts.COMPONENT
ATTEMPTS = 3
RETRY_DELAY = 600            # seconds between attempts
REBOOT_MARGIN = timedelta(minutes=90)   # above the service's TimeoutStartSec
# systemd-logind's record of a scheduled shutdown (`shutdown -r 04:00`, which
# is how unattended-upgrades times its reboot too).
SCHEDULED_SHUTDOWN = Path("/run/systemd/shutdown/scheduled")

SERVICE = "boxmunge-self-test.service"
SHOW = ["systemctl", "show", SERVICE, "-p", "ActiveState", "-p", "InvocationID", "-p", "Result"]
SHOW_TIMEOUT = 10


def _shutdown_due(now: datetime) -> str | None:
    text = read_text_nofollow_or_none(SCHEDULED_SHUTDOWN)
    if text is None:
        return None
    usec = re.search(r"^USEC=(\d+)$", text, re.M)
    if usec is None:
        return f"a shutdown is scheduled ({SCHEDULED_SHUTDOWN} does not say when)"
    at = datetime.fromtimestamp(int(usec.group(1)) / 1e6, timezone.utc)
    return f"a reboot or shutdown is due at {at:%H:%M} UTC" if at - now < REBOOT_MARGIN else None


def _not_now(paths: BoxPaths) -> str | None:
    """Why the run is skipped (the caller holds upgrade.lock), else None."""
    if os.path.lexists(paths.probation):
        return "an upgrade is in probation"
    if migration_in_progress(paths) is not None:
        return "a user-namespace migration is open"
    return _shutdown_due(rec.now_utc())


def _skip(paths: BoxPaths, why: str) -> int:
    print(f"self-test: skipped: {why}")
    log_operation(COMPONENT, f"Weekly self-test skipped: {why}", paths)
    try:
        rec.skipped(paths, why)
    except (StateError, OSError) as e:
        alerts.report_record_problem(paths, e)
        return 1
    return 0


def run_scheduled(paths: BoxPaths, *, sleep: Callable[[float], None] = time.sleep) -> int:
    """The timer's run: 0 passed, skipped or switched off; 1 otherwise."""
    if not running_as_root():
        print("ERROR: --scheduled is for boxmunge-self-test.service, which runs as root. "
              "Run `boxmunge self-test` instead.", file=sys.stderr)
        return 1
    try:
        config = load_for_job(paths, COMPONENT, reads=("self_test",))
    except ConfigError as e:
        print(f"ERROR: self-test: {e}", file=sys.stderr)
        log_error(COMPONENT, f"Weekly self-test not run: {e}", paths)
        return 1
    if not weekly_self_test_enabled(config):
        print("self-test: the weekly run is off (self_test: {weekly: false} in boxmunge.yml)")
        return 0
    invocation = os.environ.get("INVOCATION_ID")   # systemd's; none when run by hand
    if invocation:
        alerts.keep(paths, lambda: rec.scheduled_began(paths, invocation))
    code = _run_attempts(paths, sleep)
    if invocation:
        alerts.keep(paths, lambda: rec.scheduled_over(paths, invocation))
    return code


def _run_attempts(paths: BoxPaths, sleep: Callable[[float], None]) -> int:
    for attempt in range(1, ATTEMPTS + 1):
        if attempt > 1:
            print(f"self-test: could not run; attempt {attempt} of {ATTEMPTS} "
                  f"in {RETRY_DELAY // 60} minutes", flush=True)
            sleep(RETRY_DELAY)
        try:
            with upgrade_lock(paths):
                why = _not_now(paths)
                if why is not None:
                    return _skip(paths, why)
                report = self_test_cmd.attempt(paths, rec.SCHEDULED)
        except UpgradeInProgress as e:
            return _skip(paths, str(e))
        except rec.AlreadyRunning:
            return _skip(paths, "another self-test is running")
        except UpgradeStateError as e:
            report = self_test_cmd.not_started(paths, "upgrade-lock", str(e), rec.SCHEDULED)
        self_test_cmd.show(report, paths, as_json=False)
        if report.outcome != rec.COULD_NOT_RUN:
            break

    if report.success:
        alerts.announce_recovery(paths)
    else:
        failed = report.first_failure
        alerts.alert_failure(paths, report.outcome, failed.name, failed.detail)
    return report.exit_code


def _unfinished(paths: BoxPaths) -> bool:
    return self_test_cmd.left_over(paths) or "running" in rec.load(paths)


def tick(paths: BoxPaths) -> None:
    """Root's health tick: start the record on a box without one, and clear
    what a killed run left. A live run holds the run lock and is left alone."""
    if _unfinished(paths):
        try:
            with rec.run_lock(paths):
                if _unfinished(paths):
                    _clear_dead_run(paths)
        except rec.AlreadyRunning:
            pass
    rec.begin_watch(paths)


def _clear_dead_run(paths: BoxPaths) -> None:
    self_test_cmd.clear_canary(paths)
    log_operation(COMPONENT, "Cleared what an interrupted self-test left behind", paths)
    running = rec.load(paths).get("running")
    if running is not None:
        rec.finished(paths, rec.COULD_NOT_RUN, "interrupted",
                     f"the run started at {running['at']} was stopped before it finished",
                     running["trigger"])


def _service_state() -> dict[str, str]:
    """The service's ActiveState, InvocationID and Result."""
    shown = subprocess.run(SHOW, capture_output=True, text=True, timeout=SHOW_TIMEOUT, check=False)
    state = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
    if shown.returncode != 0 or not {"ActiveState", "InvocationID", "Result"} <= state.keys():
        raise RuntimeError(f"`{' '.join(SHOW)}` did not report the service's state "
                           f"(exit {shown.returncode}): {shown.stderr.strip()[:300]}")
    return state


def alert_time_limit(paths: BoxPaths) -> None:
    """Root's health tick: alert, once, for a scheduled run its service's time
    limit stopped. One the owner or a shutdown stopped is forgotten quietly;
    after a reboot systemd no longer knows the run's invocation."""
    stopped = rec.load(paths).get("scheduled")
    if stopped is None:
        return
    state = _service_state()
    same = state["InvocationID"] == stopped["invocation"]
    if same and state["ActiveState"] not in ("inactive", "failed"):
        return   # still running, or still cleaning up
    # Forgotten first: a record that cannot be written must not repeat the
    # alert at every tick.
    rec.scheduled_over(paths, stopped["invocation"])
    if same and state["Result"] == "timeout":
        why = (f"the run started at {stopped['at']} was still going at the time limit of "
               f"{SERVICE}, and was stopped")
        log_error(COMPONENT, f"Weekly self-test not finished: {why}", paths)
        alerts.alert_failure(paths, rec.COULD_NOT_RUN, "time-limit", why)
