# SPDX-License-Identifier: Apache-2.0
"""The minimum Docker Engine version boxmunge supports, and its check.

The overlay ranks each routed service's networks with gw_priority, so its
own project's networks answer its name lookups before the shared proxy
network (proxy_names.PROXY_GW_PRIORITY). Engine 28.0.0 is the first to
honour gw_priority; an older one ignores it without a word.
install.sh refuses to install or upgrade below this version (keep
bootstrap/engine-version.sh's MIN_ENGINE_VERSION in step), the upgrade's
readiness check blocks, and `doctor` reports it. Upgrading the Engine
restarts the Docker daemon and every container with it, so boxmunge names
the command and leaves the timing to the operator, as for Compose.
"""
from __future__ import annotations

import subprocess

from boxmunge.compose_version import read_version
from boxmunge.docker_run import docker_env

MIN_ENGINE_VERSION = (28, 0, 0)
UPGRADE_COMMAND = "apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io"
_COMMAND = ["docker", "version", "--format", "{{.Server.Version}}"]


def engine_version_problem() -> str | None:
    """Why the running Docker Engine is unusable, or None if it is supported."""
    want = ".".join(map(str, MIN_ENGINE_VERSION))
    try:
        result = subprocess.run(_COMMAND, capture_output=True, check=False, timeout=30,
                                env=docker_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"cannot run 'docker version': {e}"
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", "replace").strip()
        return (f"'docker version' could not read the Docker Engine's version (exit "
                f"{result.returncode}): {stderr}. Is the Docker daemon running? boxmunge "
                f"needs Docker Engine {want} or newer.")
    # Bytes, not text mode: text mode would turn CRs into newlines.
    raw = result.stdout.decode("utf-8", "replace")
    version = read_version(raw)
    if version is None:
        return (f"could not read the Docker Engine version from 'docker version', "
                f"which printed {raw!r}")
    if version[1] < MIN_ENGINE_VERSION:
        return (f"Docker Engine {version[0]} is older than {want}, which boxmunge needs "
                f"to keep each project's service names to itself. Upgrade it: "
                f"{UPGRADE_COMMAND} (this restarts the Docker daemon, and every "
                f"container with it)")
    return None
