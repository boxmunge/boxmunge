# SPDX-License-Identifier: Apache-2.0
"""Whether the gate container, just (re)created, actually stays up.

`docker compose up -d` returns once the container starts. A gate that
cannot read its config exits a moment later and restarts in a loop, and
the auth host answers 502, so a command that started it waits until it
has run for SETTLE seconds without a restart (at most TIMEOUT) and
otherwise fails with the container's last log lines.
"""
import subprocess
import time

from boxmunge.bounded_run import run_bounded
from boxmunge.plugin_artifact import docker

CONTAINER = "boxmunge-gate"
TIMEOUT = 20.0
SETTLE = 4.0
POLL = 0.5
LOG_LINES = 20
_FAILED = ("restarting", "exited", "dead")


def wait_running(paths, *, timeout=TIMEOUT, settle=SETTLE, clock=time.monotonic, sleep=time.sleep):
    """Return once the gate has been running for ``settle`` seconds with no
    restart; raise ValueError naming its state and last log lines if it
    stops, restarts, or is not settled within ``timeout``."""
    deadline = clock() + timeout
    since = None
    while True:
        status, restarts = _state()
        now = clock()
        if restarts or status in _FAILED:
            raise ValueError(_failure(paths, f"is {status} after {restarts} restart(s)"))
        if status == "running":
            since = now if since is None else since
            if now - since >= settle:
                return
        else:
            since = None
        if now >= deadline:
            raise ValueError(_failure(paths, f"is still {status} after {timeout:g} s"))
        sleep(POLL)


def _state():
    out = docker("inspect", "--format", "{{.State.Status}} {{.RestartCount}}", CONTAINER)
    text = out.decode() if isinstance(out, bytes) else out
    try:
        status, restarts = text.split()
        return status, int(restarts)
    except ValueError:
        raise ValueError(f"docker inspect {CONTAINER} gave an unexpected state {text.strip()!r}. "
                         f"Inspect sudo docker ps -a over SSH.") from None


def _failure(paths, what):
    runtime = paths.root / "gate" / "runtime"
    return (f"The passkey gate container {CONTAINER} {what}, so the UI's auth host answers 502. "
            f"Its last log lines:\n{_logs()}\n"
            f"Check that {runtime} is root's with mode 0755 and its files are boxmunge-gate's "
            f"(sudo ls -la {runtime}), and sudo docker logs {CONTAINER}, then retry.")


def _logs():
    try:
        result = run_bounded(["docker", "logs", "--tail", str(LOG_LINES), CONTAINER], timeout=30,
                             keep=16 * 1024, budget=1024 * 1024, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env={"PATH": "/usr/local/bin:/usr/bin:/bin"})
    except (OSError, subprocess.SubprocessError) as exc:
        return f"  (docker logs failed: {exc})"
    lines = result.stdout.strip() or "(none)"
    if result.returncode:
        lines += f"\n  (docker logs exited {result.returncode})"
    return "\n".join("  " + line for line in lines.splitlines())
