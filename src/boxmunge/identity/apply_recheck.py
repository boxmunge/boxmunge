# SPDX-License-Identifier: Apache-2.0
"""`upgrade --apply`: run a failed identity job once more before health judges it.

install.sh runs the gate probe before the slot swap, and the journal job runs every
five minutes throughout an upgrade. Either can meet a realm or a container that is
back a moment later. The failure stays recorded until the next run (a day for the
probe), and the upgrade shim's health check, right after the apply, would roll the
release back for it. So the apply, which already runs on the new slot, runs each
job that has a recorded failure once more, as its own unit.

It only refreshes the records and decides nothing. A job that fails again leaves its failure
for health to judge: an error. Work that a journal run did not get to, because the service is
still starting, stays on record too, but health only warns of it until a run has retried it.
A job that has no record is not run (health says that the probe has not run yet, which is a
warning).
"""
from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from typing import NamedTuple

from boxmunge.identity import gate_probe, host_paths
from boxmunge.identity.idp_starting import START_UP_WAIT, StartUpStopped, StillStarting, wait_until_started
from boxmunge.identity.service import JOURNAL_UNIT, PROBE_UNIT
from boxmunge.log import log_operation, log_warning

COMPONENT = "identity-recheck"
EARLIER = "a run that had begun before"
UNIT_WAIT = 300     # seconds for one job, which normally ends within one minute


def _systemctl(*args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, check=False, timeout=timeout)


class Failure(NamedTuple):
    text: str
    at: str | None = None           # when it was recorded, where the record says
    not_retried: bool = False       # the job's last run did not get to the failed work


def probe_failure(paths) -> Failure | None:
    """What the recorded gate probe failed on; None for a pass, or when it never ran."""
    last = gate_probe.last_result(paths)
    if last is None or last["ok"]:
        return None
    return Failure(last["problems"][0] if last["problems"] else f"check {last['failed_check']}", last["at"])


def journal_failure(paths) -> Failure | None:
    """What health reports as an error of the journal runs, one the last run found first; None
    when there is nothing."""
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.journal_ship import read_state
    state = read_state(Store(paths, AgeCipher(paths)))
    skipped = state["skipped_since"] is not None        # the last run found the lock held
    found = [Failure(f["message"], not_retried=skipped or bool(f.get("not_retried")))
             for f in state["failures"] + state["errors"]]
    return min(found, key=lambda f: f.not_retried, default=None)


JOBS: tuple[tuple[str, str, Callable], ...] = (
    ("gate probe", PROBE_UNIT, probe_failure),
    ("journal run", JOURNAL_UNIT, journal_failure),
)


def _run_unit(unit: str) -> str | None:
    """One whole run of the unit, begun now. None once it has ended; else what was still
    running when UNIT_WAIT was over."""
    earlier = False
    deadline = time.monotonic() + UNIT_WAIT

    def start() -> None:    # a oneshot: returns when the run ends; what came of it is in the record
        _systemctl("start", unit, timeout=max(1.0, deadline - time.monotonic()))

    try:
        # `start` only joins a run in progress, and that one may have begun before the
        # service was back: it is waited for, and does not count as the repeat.
        if earlier := _systemctl("is-active", unit).stdout.strip() == "activating":
            start()
            earlier = False
        _systemctl("reset-failed", unit)    # a start-limit-hit unit refuses start until reset
        start()
    except subprocess.TimeoutExpired:
        return EARLIER if earlier else "the repeat"
    return None


def _wait_for_service() -> None:
    from boxmunge.commands.identity_ensure import admin_client
    try:
        wait_until_started(admin_client("operator:supervisor"), START_UP_WAIT, realm_wait=START_UP_WAIT)
    except (StillStarting, StartUpStopped) as exc:
        print(f"  {exc}")


def repeat_failed(paths) -> None:
    """Run each identity job whose recorded result is a failure once more, on this release's code."""
    if not host_paths.identity_root(paths).is_dir():
        return
    failed = [(*job, before) for job in JOBS if (before := job[2](paths)) is not None]
    if not failed or _systemctl("is-enabled", "--quiet", host_paths.UNIT).returncode:
        return      # the units run only while the identity service is enabled
    _wait_for_service()
    for name, unit, failure, before in failed:
        print(f"  The last identity {name} failed; running it once more...")
        running = _run_unit(unit)
        still = failure(paths)
        if still is None:
            print(f"  The identity {name} passes now.")
            log_operation(COMPONENT, f"The identity {name} failed earlier and passes now", paths)
            continue
        took = f" ({running} had not ended when this job's {UNIT_WAIT} s were over; journalctl -u {unit})" if running else ""
        if running == EARLIER or not running and (still.not_retried or still.at is not None and still.at == before.at):
            text = f"The identity {name} was not retried, so its failure stays on record{took}: {still.text}"
        else:
            text = f"The identity {name} still has a failure on record{took}: {still.text}"
        print(f"  WARNING: {text}")
        log_warning(COMPONENT, text, paths)
