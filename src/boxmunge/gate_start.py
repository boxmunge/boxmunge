# SPDX-License-Identifier: Apache-2.0
"""Recreate the passkey gate, whatever an earlier attempt left behind.

Compose replaces a container by creating the new one under a temporary name,
stopping the old one and renaming. An attempt cut short in between (a time
limit, a reboot) leaves the half-made container, and the next one then fails
on a name conflict after it has stopped the old gate, or exits 0 with the new
gate created and never started. So what is left over goes first, the result
is looked at, and one failed attempt is tried again from a clean state. The
gate keeps nothing in its container, so removing one loses nothing; a gate
that runs is left up until Compose replaces it.
"""
import subprocess
import time

from boxmunge import gate_health
from boxmunge.bounded_run import run_bounded
from boxmunge.docker import compose_project_filter
from boxmunge.docker_run import _stderr_tail, docker_env

PROJECT = "boxmunge-gate"
UP_TIMEOUT = 300
CLEAN_TIMEOUT = 60
RETRY_AFTER = 5.0  # a killed Compose gets this long to end before its remains are removed
_OUTPUT = 1024 * 1024


def _docker(*args, timeout):
    """stdout of one Docker command. Any failure is a ValueError with the
    end of what the command said."""
    what = f"docker {args[0]}"
    try:
        result = run_bounded(["docker", *args], timeout=timeout, keep=_OUTPUT, budget=_OUTPUT,
                             capture_output=True, text=True, env=docker_env())
    except subprocess.TimeoutExpired:
        raise ValueError(f"{what} did not finish within {timeout} s") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"{what} failed: {exc}") from exc
    if result.returncode:
        raise ValueError(f"{what} failed (exit {result.returncode}): "
                         f"{_stderr_tail(result.stderr) or '(no error output)'}")
    return result.stdout


def _remove_leftovers():
    """Every container of the gate's Compose project but the gate that runs."""
    listed = _docker("ps", "--all", "--no-trunc", *compose_project_filter(PROJECT),
                     "--format", "{{.ID}} {{.State}} {{.Names}}", timeout=CLEAN_TIMEOUT)
    rows = [line.split() for line in listed.splitlines() if line.strip()]
    left = [row[0] for row in rows if row[1:] != ["running", gate_health.CONTAINER]]
    if left:
        _docker("rm", "--force", *left, timeout=CLEAN_TIMEOUT)


def _attempt(paths):
    _remove_leftovers()
    _docker("compose", "-p", PROJECT, "-f", str(paths.root / "gate" / "compose.yml"),
            "up", "-d", "--build", "--force-recreate", timeout=UP_TIMEOUT)
    if gate_health.inspect_state().status == "created":
        raise ValueError(f"docker compose created {gate_health.CONTAINER} but did not start it")


def recreate(paths, *, sleep=time.sleep):
    """The gate, rebuilt from the installed release's files and started.
    Raises ValueError with the reason when two attempts fail. Whether the
    gate then stays up is the caller's question (gate_health)."""
    try:
        return _attempt(paths)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        first = exc
    sleep(RETRY_AFTER)
    try:
        return _attempt(paths)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        second = exc
    sleep(RETRY_AFTER)
    try:
        _remove_leftovers()  # an older release, after a rollback, does not clean up for itself
        cleaned = ""
    except ValueError as exc:
        cleaned = f" What it left could not be removed either: {exc}."
    raise ValueError(f"The passkey gate container {gate_health.CONTAINER} could not be recreated, in two attempts. "
                     f"First: {first}. Second: {second}.{cleaned} UI sign-in may answer 502. See sudo docker ps -a "
                     f"and sudo journalctl -u docker, then run sudo systemctl restart {gate_health.UNIT}.") from second
