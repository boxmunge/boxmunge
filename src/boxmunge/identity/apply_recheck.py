# SPDX-License-Identifier: Apache-2.0
"""`upgrade --apply`: run a failed identity job once more before health judges it.

install.sh runs the gate probe before the slot swap, and the journal job runs every
five minutes throughout an upgrade. Either can meet a realm or a container that is
back a moment later. The failure stays recorded until the next run (a day for the
probe), and the upgrade shim's health check, right after the apply, would roll the
release back for it. So the apply, which already runs on the new slot, runs each
job that has a recorded failure once more, as its own unit.

It only refreshes the records and decides nothing: a job that fails again leaves its
failure for health to judge, and one that has no record is not run (health says that
the probe has not run yet, which is a warning).
"""
from __future__ import annotations

import subprocess
import time
from collections.abc import Callable

from boxmunge.identity import gate_probe, host_paths
from boxmunge.identity.idp_starting import START_UP_WAIT, StartUpStopped, StillStarting, wait_until_started
from boxmunge.identity.service import JOURNAL_UNIT, PROBE_UNIT
from boxmunge.log import log_operation, log_warning

COMPONENT = "identity-recheck"
UNIT_WAIT = 300     # seconds for one job, which normally ends within one minute


def _systemctl(*args: str, timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, check=False, timeout=timeout)


def probe_failure(paths) -> str | None:
    """What the recorded gate probe failed on; None for a pass, or when it never ran."""
    last = gate_probe.last_result(paths)
    if last is None or last["ok"]:
        return None
    return last["problems"][0] if last["problems"] else f"check {last['failed_check']}"


def journal_failure(paths) -> str | None:
    """What health reports as an error of the last journal run; None when there is nothing."""
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.journal_ship import read_state
    state = read_state(Store(paths, AgeCipher(paths)))
    return next((f["message"] for f in state["failures"] + state["errors"]), None)


JOBS: tuple[tuple[str, str, Callable], ...] = (
    ("gate probe", PROBE_UNIT, probe_failure),
    ("journal run", JOURNAL_UNIT, journal_failure),
)


def _run_unit(unit: str) -> bool:
    """One whole run of the unit, begun now; False when it has not ended after UNIT_WAIT."""
    deadline = time.monotonic() + UNIT_WAIT

    def start() -> None:    # a oneshot: returns when the run ends; what came of it is in the record
        _systemctl("start", unit, timeout=max(1.0, deadline - time.monotonic()))

    try:
        # `start` only joins a run in progress, and that one may have begun before the
        # service was back: it is waited for, and does not count as the repeat.
        if _systemctl("is-active", unit).stdout.strip() == "activating":
            start()
        _systemctl("reset-failed", unit)    # a start-limit-hit unit refuses start until reset
        start()
    except subprocess.TimeoutExpired:
        return False
    return True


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
    failed = [job for job in JOBS if job[2](paths) is not None]
    if not failed or _systemctl("is-enabled", "--quiet", host_paths.UNIT).returncode:
        return      # the units run only while the identity service is enabled
    _wait_for_service()
    for name, unit, failure in failed:
        print(f"  The last identity {name} failed; running it once more...")
        ended = _run_unit(unit)
        still = failure(paths)
        if still is None:
            print(f"  The identity {name} passes now.")
            log_operation(COMPONENT, f"The identity {name} failed earlier and passes now", paths)
            continue
        took = "" if ended else f" (the repeat had not ended after {UNIT_WAIT} s; journalctl -u {unit})"
        text = f"The identity {name} still has a failure on record{took}: {still}"
        print(f"  WARNING: {text}")
        log_warning(COMPONENT, text, paths)
