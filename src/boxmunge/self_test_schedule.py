# SPDX-License-Identifier: Apache-2.0
"""The weekly self-test (boxmunge-self-test.timer) and root's five-minute
tidy-up after a run that was killed.

Each attempt holds upgrade.lock, so no upgrade starts under it: auto-update
waits for it (longer than an attempt may take), and an upgrade or rollback
the owner starts stops the run (self_test_stop), or kills it after 90
seconds; either is then a skip. The lock is let go between attempts. The run
is skipped, and the reason recorded, while an upgrade holds the lock or is in
probation (it may still be rolled back, and the run's hold on upgrade.lock
would make the shim's check-probation skip its turns), while a user-namespace
migration is open, and when a shutdown is scheduled within the time a run can
take.

Only a run that could not get as far as judging the backup is tried again,
one that found another self-test running included.

A run that systemd stopped (the service's time limit, memory) cannot tell
that from `systemctl stop` or a shutdown: each is a SIGTERM, or a SIGKILL that
may come before the run wrote anything. The health tick records it and sends
its alert, from systemd's result for that start of the service.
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
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.scheduled_jobs.systemd import when as systemd_time
from boxmunge.self_test_stop import stopped_for_upgrade
from boxmunge.state import StateError
from boxmunge.upgrade_state import UpgradeInProgress, UpgradeStateError, upgrade_lock
from boxmunge.userns.marker import migration_in_progress

COMPONENT = alerts.COMPONENT
ATTEMPTS = 3
RETRY_DELAY = 600            # seconds between attempts
ALERT_RETRY = timedelta(hours=24)   # from the start of the run an alert is about
REBOOT_MARGIN = timedelta(minutes=90)   # above the service's TimeoutStartSec
# systemd-logind's record of a scheduled shutdown (`shutdown -r 04:00`, which
# is how unattended-upgrades times its reboot too).
SCHEDULED_SHUTDOWN = Path("/run/systemd/shutdown/scheduled")

SERVICE = "boxmunge-self-test.service"
PROPERTIES = ("ActiveState", "InvocationID", "Result", "ExecMainStartTimestamp",
              "InactiveEnterTimestamp")
SHOW = ["systemctl", "show", SERVICE, "--timestamp=unix", "-p", ",".join(PROPERTIES)]
SHOW_TIMEOUT = 10
# The results that say the box ended the run, not its owner: the step to name
# and what happened.
ENDED_BY_BOX = {
    "timeout": ("time-limit", f"was still going at the time limit of {SERVICE}, and was stopped"),
    "oom-kill": ("out-of-memory", "was stopped because the box ran out of memory"),
}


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
    try:
        code = _run_attempts(paths, sleep)
    except BaseException:
        if stopped_for_upgrade(paths, invocation):
            _made_way(paths, invocation)
        raise
    if invocation:
        alerts.keep(paths, lambda: rec.scheduled_over(paths, invocation))
    return code


def _made_way(paths: BoxPaths, invocation: str) -> None:
    log_operation(COMPONENT, "Weekly self-test skipped: an upgrade or rollback started", paths)
    alerts.keep(paths, lambda: rec.stopped_for_upgrade(paths, invocation))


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
        except rec.AlreadyRunning as e:
            report = self_test_cmd.not_started(paths, "run-lock", str(e), rec.SCHEDULED)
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
    record = rec.load(paths)
    running = record.get("running")
    invocation = record.get("scheduled", {}).get("invocation")
    foreign = None
    try:
        self_test_cmd.clear_canary(paths)
    except self_test_cmd.NotTheSelfTests as e:
        foreign = e
    else:
        log_operation(COMPONENT, "Cleared what an interrupted self-test left behind", paths)
    if (running is not None and running["trigger"] == rec.SCHEDULED
            and stopped_for_upgrade(paths, invocation)):
        _made_way(paths, invocation)
    elif running is not None:
        rec.finished(paths, rec.COULD_NOT_RUN, "interrupted",
                     f"the run started at {running['at']} was stopped before it finished",
                     running["trigger"])
    if foreign is not None:   # with no `running` left, the next tick has nothing to clear
        log_error(COMPONENT, f"An interrupted self-test was not cleared up: {foreign}", paths)


def _service_state() -> dict[str, str]:
    """The service's PROPERTIES."""
    shown = subprocess.run(SHOW, capture_output=True, text=True, timeout=SHOW_TIMEOUT, check=False)
    state = dict(line.split("=", 1) for line in shown.stdout.splitlines() if "=" in line)
    if shown.returncode != 0 or not set(PROPERTIES) <= state.keys():
        raise RuntimeError(f"`{' '.join(SHOW)}` did not report the service's state "
                           f"(exit {shown.returncode}): {shown.stderr.strip()[:300]}")
    return state


def _time(state: dict[str, str], name: str) -> datetime:
    """That time of a start the box ended. systemd has both of one that ran:
    without it the run cannot be placed before or after what the record
    holds, so none is made up; the tick reports it, and asks again."""
    try:
        at = systemd_time(state[name])
    except ValueError as e:
        raise RuntimeError(f"systemd's {name} of {SERVICE} cannot be read: {e}") from e
    if at is None:
        raise RuntimeError(f"systemd gave no {name} for the failed {SERVICE}")
    return rec.when(at)


def alert_time_limit(paths: BoxPaths) -> None:
    """Root's health tick: record and alert, once, a scheduled run the box
    itself ended (ENDED_BY_BOX), one that ended while it was still starting
    included. One the owner, an upgrade or a shutdown stopped is
    forgotten quietly; after a reboot systemd no longer knows the run's
    invocation. So is one from before the record began. The alert is of
    the failed restore if the run had found one: it may have been stopped
    before it could send that itself. A run that had passed, or that a later
    run's result follows, is only logged. An alert no channel took is sent
    again at the next tick, for ALERT_RETRY, unless there is no channel to
    take it."""
    # The record first: a run that begins in between is then not taken for one
    # systemd no longer knows.
    record = rec.load(paths)
    state = _service_state()
    stopped = record.get("scheduled")
    if stopped is None:
        if (state["ActiveState"] != "failed" or state["Result"] not in ENDED_BY_BOX
                or state["InvocationID"] in ("", record.get("settled"))):
            return
        began, ended = (_time(state, name) for name in
                        ("ExecMainStartTimestamp", "InactiveEnterTimestamp"))
        if rec.settle_older(paths, state["InvocationID"], ended):
            return
        rec.scheduled_unwritten(paths, state["InvocationID"], began)
        stopped = rec.load(paths).get("scheduled")
        if stopped is None or stopped["invocation"] != state["InvocationID"]:
            return   # a new run has begun, and the next tick judges that one
    same = state["InvocationID"] == stopped["invocation"]
    if same and state["ActiveState"] not in ("inactive", "failed"):
        return   # still running, or still cleaning up
    if stopped_for_upgrade(paths, stopped["invocation"]):
        _made_way(paths, stopped["invocation"])
        return
    if same and state["Result"] in ENDED_BY_BOX:
        step, ended = ENDED_BY_BOX[state["Result"]]
        why = f"the run of {stopped['at']} {ended}"
        result = rec.ended_by_box(paths, stopped["invocation"], step, why)
        if (result is not None
                and not alerts.alert_failure(paths, result["outcome"], result["step"],
                                             result["reason"])
                and alerts.has_channel(paths)):
            if rec.now_utc() - rec.when(stopped["at"]) < ALERT_RETRY:
                log_warning(COMPONENT, f"Alert not delivered ({why}); retrying on the next tick",
                            paths)
                return
            log_error(COMPONENT, f"Alert not delivered in {ALERT_RETRY.days * 24} hours ({why}); "
                                 f"it is not sent again", paths)
        if result is None:
            log_operation(COMPONENT, f"Weekly self-test ended early, and the result already "
                                     f"recorded stands: {why}", paths)
        else:
            log_error(COMPONENT, f"Weekly self-test not finished: {why}", paths)
    # Last: an alert that went out and a record that then cannot be written
    # is said again, and the failed write is reported by the tick.
    rec.scheduled_over(paths, stopped["invocation"])
