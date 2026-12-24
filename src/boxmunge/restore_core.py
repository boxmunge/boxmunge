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
from pathlib import Path

from boxmunge.docker_run import docker_env
from boxmunge.restore_safety import RestoreError
from boxmunge.safe_text import clean
from boxmunge.service_exec import ServiceCommandTimeout, run_in_service

RESTORE_COMMAND_TIMEOUT = 600  # seconds; matches the backup dump budget
_READY_ATTEMPTS = 30
_READY_INTERVAL = 1.0
_NO_HEALTHCHECK_GRACE = 2.0


def wait_ready(project_name: str, service: str) -> None:
    """Wait until the backup service is healthy (or running, without a
    healthcheck). Raise RestoreError if it never gets there."""
    container = f"{project_name}-{service}-1"
    fmt = "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
    last = ""
    for _ in range(_READY_ATTEMPTS):
        result = subprocess.run(
            ["docker", "inspect", "--format", fmt, container],
            capture_output=True, text=True, check=False, timeout=10,
            env=docker_env(),
        )
        last = result.stdout.strip() or result.stderr.strip()
        state, _, health = last.partition(" ")
        if result.returncode == 0 and state == "running":
            if health == "healthy":
                return
            if health == "none":
                time.sleep(_NO_HEALTHCHECK_GRACE)
                return
        time.sleep(_READY_INTERVAL)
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
