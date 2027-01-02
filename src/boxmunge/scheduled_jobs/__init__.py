# SPDX-License-Identifier: Apache-2.0
"""The box's scheduled jobs: which run now, how each last ended, when each runs next.

systemd's timers start boxmunge's nightly and periodic work (backups, the
security scan, updates) and a few of the OS's own (AIDE's daily check, apt's
refresh and upgrade). Root's five-minute health tick (check-all) asks
systemd about each (systemd: one `systemctl show`) and writes a record
(record: root's, in state/), which the API worker's `schedule.get` reads.
A record is up to five minutes old: a job that started or ended since is
shown as it was then; `as_of` says when.

The health timer itself is left out: its service is the tick writing the
record, so it would always read as running. `as_of` is its last run.
"""
from __future__ import annotations

from typing import NamedTuple


class Job(NamedTuple):
    timer: str
    service: str
    label: str
    kind: str      # "boxmunge" or "os"


def _ours(name: str, label: str) -> Job:
    return Job(f"boxmunge-{name}.timer", f"boxmunge-{name}.service", label, "boxmunge")


# Every boxmunge timer in systemd/ but the health tick's (tests/test_scheduled_jobs.py checks).
JOBS = (
    _ours("backup", "Nightly backups"),
    _ours("backup-sync", "Off-site backup copy"),
    _ours("rehearsal", "Backup rehearsal"),
    _ours("maintenance", "Security scan and container updates"),
    _ours("kev-watch", "Watch for newly exploited flaws"),
    _ours("auto-update", "boxmunge security updates"),
    _ours("docker-patch", "Docker updates"),
    _ours("log-retention", "Log clean-up"),
    _ours("self-test", "Weekly backup and restore self-test"),
    _ours("audit-rotate", "Audit log rotation"),
    _ours("userns-commit", "Container isolation switch-over"),
    _ours("identity-journal", "Sign-in service journal and realm backups"),
    _ours("identity-probe", "Sign-in gate check"),
    Job("dailyaidecheck.timer", "dailyaidecheck.service", "File integrity check (AIDE)", "os"),
    Job("apt-daily.timer", "apt-daily.service", "OS package list refresh", "os"),
    Job("apt-daily-upgrade.timer", "apt-daily-upgrade.service", "OS updates", "os"),
)
LEFT_OUT = {"boxmunge-health.timer": "the tick that writes the record (as_of is its last run)"}

# How systemd says a run ended (the service's Result, `-` as `_`); anything else is `other`.
RESULTS = ("success", "exit_code", "signal", "core_dump", "timeout", "watchdog",
           "start_limit_hit", "resources", "oom_kill", "exec_condition", "protocol", "other")
# A job's state: running now; scheduled (its timer waits); off (its timer is
# stopped, so it runs only when started by hand); missing (a boxmunge timer
# systemd does not know: not installed). An OS timer that is not there is left out.
STATES = ("running", "scheduled", "off", "missing")

# The reasons plugins see. Stable: a dashboard may match on them.
WHAT = "schedule"
