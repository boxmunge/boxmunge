# SPDX-License-Identifier: Apache-2.0
"""The host-side steps of a Docker patch run (docker_patch): apt, and what
the daemon says before and after. Each raises PatchStepError, naming what
failed; nothing here decides what to do about it."""
from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Iterable

from boxmunge import safe_text
from boxmunge.docker import DockerError, compose_project_filter, project_restart_policies
from boxmunge.docker_run import docker_env

APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C",
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
# Long enough for unattended-upgrades or apt-daily to finish with the dpkg lock.
_APT_LOCK = ["-o", "DPkg::Lock::Timeout=900"]
_APT_TIMEOUT = 45 * 60
DAEMON_WAIT_SECS = 300
CONTAINERS_WAIT_SECS = 180
_POLL_SECS = 5


class PatchStepError(Exception):
    """A step of the patch run failed; the message says which and why."""


def _apt(argv: list[str], what: str) -> None:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, check=False,
                                timeout=_APT_TIMEOUT, env=APT_ENV)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PatchStepError(f"{what}: {e}") from e
    if result.returncode != 0:
        tail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-5:])
        raise PatchStepError(f"{what} failed (exit {result.returncode}): "
                             f"{safe_text.clean(tail, 1000)}")


def refresh_lists() -> None:
    _apt(["apt-get", "update", "-qq", *_APT_LOCK], "apt-get update")


def install(versions: dict[str, str], *, downgrade: bool = False) -> None:
    """Install exactly these package versions, never a package not
    installed already, keeping every configuration file as it is (the
    daemon's userns-remap and log settings in /etc/docker/daemon.json)."""
    argv = ["apt-get", "install", "-y", "-qq", "--no-install-recommends",
            *_APT_LOCK, "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
            "--allow-downgrades" if downgrade else "--only-upgrade"]
    _apt(argv + [f"{name}={version}" for name, version in sorted(versions.items())],
         "rolling the Docker packages back" if downgrade else "installing the Docker packages")


def _docker(argv: list[str], timeout: int = 30) -> str:
    try:
        result = subprocess.run(["docker", *argv], capture_output=True, text=True,
                                check=False, timeout=timeout, env=docker_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PatchStepError(f"docker {argv[0]}: {e}") from e
    if result.returncode != 0:
        raise PatchStepError(f"docker {argv[0]} failed (exit {result.returncode}): "
                             f"{safe_text.clean(result.stderr.strip(), 500)}")
    return result.stdout


def userns_remapped() -> bool:
    """Whether the running daemon remaps user namespaces."""
    try:
        options = json.loads(_docker(["info", "--format", "{{json .SecurityOptions}}"]))
    except json.JSONDecodeError as e:
        raise PatchStepError(f"docker info printed no security options: {e}") from e
    return any(isinstance(o, str) and o.startswith("name=userns") for o in options or [])


def wait_for_daemon(secs: int = DAEMON_WAIT_SECS) -> None:
    """Return once the daemon answers; PatchStepError after `secs`."""
    deadline = time.monotonic() + secs
    while True:
        try:
            _docker(["info", "--format", "{{.ServerVersion}}"])
            return
        except PatchStepError as e:
            if time.monotonic() >= deadline:
                raise PatchStepError(f"the Docker daemon did not answer within {secs}s "
                                     f"after the packages were installed: {e}") from e
        time.sleep(_POLL_SECS)


def running_containers() -> set[str]:
    return {n for n in _docker(["ps", "--format", "{{.Names}}"]).split() if n}


def restarting_containers() -> set[str]:
    """The running containers a restart brings back: those with a restart
    policy (Docker restarts them) other than Compose's one-off `run` ones."""
    names = sorted(running_containers())
    if not names:
        return set()
    out = _docker(["inspect", "--format", "{{.Name}}|{{.HostConfig.RestartPolicy.Name}}|"
                   '{{index .Config.Labels "com.docker.compose.oneoff"}}', *names])
    kept = set()
    for line in out.splitlines():
        name, _, rest = line.strip().partition("|")
        policy, _, oneoff = rest.partition("|")
        if name and policy not in ("", "no") and oneoff != "True":
            kept.add(name.lstrip("/"))
    return kept


def missing_after(expected: Iterable[str], secs: int = CONTAINERS_WAIT_SECS) -> list[str]:
    """The containers of `expected` still not running after up to `secs`."""
    expected = set(expected)
    deadline = time.monotonic() + secs
    while True:
        missing = sorted(expected - running_containers())
        if not missing or time.monotonic() >= deadline:
            return missing
        time.sleep(_POLL_SECS)


def stopped_restartable(project: str) -> list[str]:
    """The stopped containers of compose project `project` with any restart
    policy but `no` (always, unless-stopped, on-failure): what a daemon
    restart could act on, depending on how each container stopped."""
    try:
        policies = project_restart_policies(project_name=project)
    except (DockerError, ValueError) as e:
        raise PatchStepError(f"{project}: {e}") from e
    running = running_containers()
    return sorted(n for n, policy in policies.items() if policy != "no" and n not in running)


def running_in(project: str) -> list[str]:
    """The running containers of compose project `project`."""
    try:
        argv = ["ps", *compose_project_filter(project), "--format", "{{.Names}}"]
    except ValueError as e:
        raise PatchStepError(f"{project}: {e}") from e
    return sorted(n for n in _docker(argv).split() if n)
