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
the command and leaves the timing to the operator, as for Compose: the
upgrade of a Docker from Docker's repository, or the repository's setup for
one that came from elsewhere (upgrade_advice).
"""
from __future__ import annotations

import subprocess

from boxmunge.compose_version import read_version
from boxmunge.docker_run import docker_env

MIN_ENGINE_VERSION = (28, 0, 0)
UPGRADE_COMMAND = "apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io"
# Docker's repository and its packages, as bootstrap/init-host.sh sets them
# up, for a Docker that came from elsewhere (Debian's docker.io), which
# UPGRADE_COMMAND would skip ("docker-ce is not installed"). Keep in step
# with bootstrap/engine-version.sh.
REPO_INSTALL_COMMAND = (
    "sh -c '. /etc/os-release && install -m 0755 -d /etc/apt/keyrings && "
    "curl -fsSL --proto =https --proto-redir =https \"https://download.docker.com/linux/$ID/gpg\" | gpg --dearmor -o "
    "/etc/apt/keyrings/docker.gpg && echo \"deb [arch=$(dpkg --print-architecture) "
    "signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/$ID "
    "$VERSION_CODENAME stable\" > /etc/apt/sources.list.d/docker.list && apt-get update && "
    "apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin "
    "docker-compose-plugin'")
CAVEAT = ("Docker's repository installs its current release, which may be a newer major "
          "than this box runs (29.x, say, with containerd moving from 1.7 to 2.x): read "
          "Docker's release notes first. Run it as root at a quiet time: it restarts the "
          "Docker daemon and every container with it. Until the Engine is upgraded, this "
          "box installs no boxmunge release, security releases included; boxmunge does not "
          "upgrade the Engine itself, and its nightly Docker patching stays within the "
          "installed major version.")
_COMMAND = ["docker", "version", "--format", "{{.Server.Version}}"]


def _from_docker_repo() -> bool | None:
    """Whether dpkg has docker-ce (Docker's own package) installed, or None
    when dpkg-query cannot say."""
    try:
        result = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Status}", "docker-ce"],
                                capture_output=True, text=True, check=False, timeout=30,
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.returncode == 0 and result.stdout.strip() == "installed"


def upgrade_advice() -> str:
    """How to bring the Engine to the minimum, for where this Docker came from."""
    repo = (f"This Docker did not come from Docker's apt repository (docker-ce is not "
            f"installed), so apt cannot upgrade it: add the repository and install Docker "
            f"from it: {REPO_INSTALL_COMMAND}. apt replaces Debian's docker.io, containerd "
            f"and runc packages with Docker's.")
    found = _from_docker_repo()
    if found is None:
        return (f"Whether Docker came from Docker's apt repository could not be told "
                f"(dpkg-query did not run). If it did, upgrade it: {UPGRADE_COMMAND}. "
                f"If not: {repo} {CAVEAT}")
    if found:
        return f"Upgrade it from Docker's apt repository: {UPGRADE_COMMAND}. {CAVEAT}"
    return f"{repo} {CAVEAT}"


def engine_version_problem(*, advise: bool = True) -> str | None:
    """Why the running Docker Engine is unusable, or None if it is supported.
    An Engine below the minimum is told with upgrade_advice, unless not
    `advise` (the readiness check gives it as the remedy)."""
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
                f"to keep each project's service names to itself."
                + (f" {upgrade_advice()}" if advise else ""))
    return None
