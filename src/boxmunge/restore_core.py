# SPDX-License-Identifier: Apache-2.0
"""The two steps every restore of a snapshot shares: wait until the backup
service answers, then feed the decrypted snapshot to the project's own
restore command inside it.

`restore` runs them on production, a rehearsal (boxmunge.recovery) on its own
separate copy; each says which Compose project it means.
"""
from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from boxmunge.docker_run import docker_env
from boxmunge.restore_safety import RestoreError
from boxmunge.safe_text import clean
from boxmunge.service_exec import ServiceCommandTimeout, run_in_service

RESTORE_COMMAND_TIMEOUT = 600  # seconds; matches the backup dump budget
_READY_ATTEMPTS = 120   # mysql on empty data can take over a minute on a small box
_READY_INTERVAL = 1.0
_NO_HEALTHCHECK_GRACE = 2.0
_LOOK = ("{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
         " {{len .Config.ExposedPorts}}")
_TCP_LISTEN = "0A"


def _loopback(address: str) -> bool:
    """Whether a /proc/net/tcp or tcp6 address (hex, each 32-bit word in host
    order, which is little-endian on amd64 and arm64) is 127.0.0.0/8 or ::1."""
    if len(address) == 8 or address.startswith("0000000000000000FFFF0000"):
        return address.endswith("7F")
    return address == "00000000000000000000000001000000"


def _listens(table: str) -> bool:
    """Whether a listing of /proc/net/tcp and tcp6 has a TCP port open to more
    than the container itself."""
    for row in table.splitlines():
        fields = row.split()
        if len(fields) > 3 and fields[3] == _TCP_LISTEN \
                and not _loopback(fields[1].partition(":")[0]):
            return True
    return False


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=False,
                              timeout=30, env=docker_env())
    except subprocess.TimeoutExpired as e:
        raise RestoreError(f"docker {args[0]} did not answer within {e.timeout:.0f} s") from e


def _not_open_yet(container: str) -> bool:
    """Whether to go on waiting for the container to open a port to others. An image
    without `cat` (126 or 127) can't show its ports and is not waited for. tcp6 is
    missing where IPv6 is off, so `cat` failing with a listing is an answer; without
    one the container was not up to it, and is asked again."""
    result = _docker("exec", container, "cat", "/proc/net/tcp", "/proc/net/tcp6")
    if "local_address" not in result.stdout:
        return result.returncode not in (126, 127)
    return not _listens(result.stdout)


def wait_ready(project_name: str, service: str, *, echo: Callable[[str], None] = print) -> None:
    """Wait until the backup service can take a restore: running, healthy if it has
    a healthcheck, and listening if it exposes a port. Raise RestoreError if it
    never runs or never gets healthy.

    A database on empty data first sets itself up with a temporary server, then
    stops that one and starts the real one. The temporary server answers on its
    socket or on loopback only (postgres, mysql, mariadb and mongo images), so a
    healthcheck can pass on it, and a restore begun then is cut off. A port open to
    other containers is the real server's.

    A service that exposes a port it never opens (an app image run as a worker) is
    restored into once the wait is over, with a line that says so."""
    container = f"{project_name}-{service}-1"
    last = ""
    announced = False
    for _ in range(_READY_ATTEMPTS):
        result = _docker("inspect", "--format", _LOOK, container)
        last = result.stdout.strip() or result.stderr.strip()
        closed = False
        if result.returncode == 0:
            state, health, exposed = last.split()
            last = f"{state} {health}"
            if state == "running" and health in ("healthy", "none"):
                closed = exposed != "0" and _not_open_yet(container)
                if not closed:
                    if health == "none":
                        time.sleep(_NO_HEALTHCHECK_GRACE)
                    return
                if not announced:
                    echo(f"  Waiting for {service} to open its port...")
                    announced = True
        time.sleep(_READY_INTERVAL)
    if closed:
        echo(f"  {service} opened no port that other services can reach; restoring anyway")
        return
    raise RestoreError(
        f"{service} did not become ready for restore "
        f"(last state: {last or 'unknown'})"
    )


def run_restore_command(
    project_dir: Path, project_name: str, service: str,
    restore_command: str, plaintext: int, *, compose_file: Path | None = None,
) -> None:
    """`plaintext`: decrypted_snapshot's descriptor; read from the start.
    `compose_file`: the file that defines the service, where it is not the
    project's own (a rehearsal's)."""
    with os.fdopen(os.dup(plaintext), "rb") as inf:
        inf.seek(0)
        try:
            result = run_in_service(
                project_dir, project_name, service, restore_command,
                timeout=RESTORE_COMMAND_TIMEOUT, stdin=inf, capture_output=True, text=True,
                compose_file=compose_file,
            )
        except ServiceCommandTimeout as e:
            raise RestoreError(f"restore_command {e}") from e
    if result.returncode != 0:
        raise RestoreError(f"restore_command failed: {clean(result.stderr.strip())}")
