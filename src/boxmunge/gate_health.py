# SPDX-License-Identifier: Apache-2.0
"""Gate container state and bounded diagnostics for startup and health.

`docker compose up -d` returns once the container starts. A gate that
cannot read its config exits a moment later and restarts in a loop, and
the auth host answers 502, so a command that started it waits until it
has run for SETTLE seconds without a restart (at most TIMEOUT) and
otherwise fails with the container's last log lines.
"""
from dataclasses import dataclass
from datetime import datetime
import subprocess
import time

from boxmunge.bounded_run import run_bounded

CONTAINER = "boxmunge-gate"
UNIT = "boxmunge-gate.service"
TIMEOUT = 20.0
SETTLE = 4.0
POLL = 0.5
LOG_LINES = 20
_FAILED = ("restarting", "exited", "dead")


class GateMissing(ValueError):
    """Docker has no gate container while its boot service may be rebuilding it."""


@dataclass(frozen=True)
class GateState:
    status: str
    restarting: bool
    restarts: int
    started_at: datetime


def wait_running(paths, *, timeout=TIMEOUT, settle=SETTLE, clock=time.monotonic, sleep=time.sleep):
    """Return once the gate has been running for ``settle`` seconds with no
    restart; raise ValueError naming its state and last log lines if it
    stops, restarts, or is not settled within ``timeout``."""
    deadline = clock() + timeout
    since = None
    while True:
        state = inspect_state()
        status, restarts = state.status, state.restarts
        now = clock()
        if state.restarting or restarts or status in _FAILED:
            raise ValueError(failure(paths, f"is {status} after {restarts} restart(s)"))
        if status == "running":
            since = now if since is None else since
            if now - since >= settle:
                return
        else:
            since = None
        if now >= deadline:
            raise ValueError(failure(paths, f"is still {status} after {timeout:g} s"))
        sleep(POLL)


def inspect_state():
    """Read the gate's state; preserve Docker's diagnostic when inspect fails."""
    fmt = "{{.State.Status}} {{.State.Restarting}} {{.RestartCount}} {{.State.StartedAt}}"
    result = run_bounded(["docker", "inspect", "--format", fmt, CONTAINER], timeout=10,
                         keep=4096, budget=64 * 1024, capture_output=True, text=True,
                         env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    if result.returncode:
        if any(text in result.stderr.lower() for text in ('no such object:', 'no such container:')):
            raise GateMissing(f"docker inspect {CONTAINER} failed: {result.stderr.strip()}")
        raise ValueError(f"docker inspect {CONTAINER} failed: "
                         f"{result.stderr.strip() or f'exit {result.returncode}'}")
    text = result.stdout
    try:
        status, restarting, restarts, started_at = text.split()
        started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        if restarting not in {"true", "false"} or int(restarts) < 0 or started.tzinfo is None:
            raise ValueError("invalid container state")
        return GateState(status, restarting == "true", int(restarts), started)
    except ValueError:
        raise ValueError(f"docker inspect {CONTAINER} gave an unexpected state {text.strip()!r}. "
                         f"Inspect sudo docker ps -a over SSH.") from None


def failure(paths, what):
    """Explain a gate failure with its logs and SSH recovery commands."""
    runtime = paths.root / "gate" / "runtime"
    return (f"The passkey gate container {CONTAINER} {what}; the UI's auth host may answer 502. "
            f"Its last {LOG_LINES} log lines:\n{logs()}\n"
            f"Check that {runtime} is root's with mode 0755 and its files are boxmunge-gate's "
            f"(sudo ls -la {runtime}), and sudo docker logs {CONTAINER}. "
            "If UI configuration is missing, run sudo boxmunge-server ui setup "
            "--auth-host auth.example.com with your auth hostname; otherwise run "
            "sudo boxmunge-server plugin heal over SSH, then retry.")


def logs():
    """Return up to twenty bounded log lines, plus any collection failure."""
    try:
        result = run_bounded(["docker", "logs", "--tail", str(LOG_LINES), CONTAINER], timeout=30,
                             keep=16 * 1024, budget=1024 * 1024, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError) as exc:
        return f"  (docker logs failed: {exc})"
    lines = (result.stdout.strip() or "(none)").splitlines()[-LOG_LINES:]
    if result.returncode:
        lines.append(f"(docker logs exited {result.returncode})")
    return "\n".join("  " + line for line in lines)
