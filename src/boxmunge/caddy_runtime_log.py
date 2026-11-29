# SPDX-License-Identifier: Apache-2.0
"""Read Caddy's runtime log, bounded.

Caddy writes its runtime log (certificates, config, errors) to the
container's stderr; the site access logs go to stdout
(caddy._access_log_lines), so stdout is discarded unread here. `docker
logs --since --tail` bounds what docker sends, and run_bounded bounds what
this process keeps: more than RUNTIME_LOG_BYTES of runtime log in the
window is refused, naming a narrower window, rather than cut silently.
"""
from __future__ import annotations

import subprocess

from boxmunge.bounded_run import OutputBudgetExceeded, OutputError, run_bounded
from boxmunge.docker import DockerError
from boxmunge.docker_run import docker_env

CADDY_CONTAINER = "boxmunge-caddy"   # caddy/compose.yml's container_name
RUNTIME_LOG_BYTES = 16 * 1024 * 1024
# Lines docker sends from the end of the window, access log lines included.
RUNTIME_LOG_TAIL = 200_000
READ_TIMEOUT = 60
_ERROR_TAIL_CHARS = 2000


def read_caddy_runtime_log(since_minutes: int) -> str:
    """The runtime log lines Caddy wrote in the last *since_minutes*.
    DockerError, saying why, when they cannot be read."""
    cmd = ["docker", "logs", f"--since={since_minutes}m", f"--tail={RUNTIME_LOG_TAIL}",
           CADDY_CONTAINER]
    try:
        result = run_bounded(cmd, timeout=READ_TIMEOUT, env=docker_env(),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, text=True,
                             keep=RUNTIME_LOG_BYTES, budget=RUNTIME_LOG_BYTES)
    except FileNotFoundError as e:
        raise DockerError(f"docker is not available here ({e}), so Caddy's log "
                          f"cannot be read") from e
    except subprocess.TimeoutExpired as e:
        raise DockerError(f"docker logs {CADDY_CONTAINER} did not finish within "
                          f"{READ_TIMEOUT} s") from e
    except OutputBudgetExceeded as e:
        raise DockerError(f"Caddy wrote more than {RUNTIME_LOG_BYTES // (1024 * 1024)} MiB "
                          f"of runtime log in the last {since_minutes} minutes; ask for a "
                          f"shorter window (e.g. --since 1h)") from e
    except OutputError as e:
        raise DockerError(f"docker logs {CADDY_CONTAINER}: {e.reason}") from e
    if result.returncode != 0:
        raise DockerError(f"docker logs {CADDY_CONTAINER} failed (exit {result.returncode}): "
                          f"{_docker_error(result.stderr)}")
    return result.stderr


def _docker_error(stderr: str) -> str:
    """Docker's own error, the last line of stderr when docker wrote it.
    Any other last line is Caddy's, which may name any project's domains."""
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    if not lines:
        return "(it printed no error text)"
    if lines[-1].startswith("Error"):
        return lines[-1][-_ERROR_TAIL_CHARS:]
    return "(docker's error text is not shown: its output ended in Caddy log lines)"
