# SPDX-License-Identifier: Apache-2.0
"""The service commands a run issues: systemctl, journalctl, fail2ban-client,
and docker (through docker_run, in its fixed environment) for the json-file logs.

Each raises BoundsError naming the command and its error output. Tests hand
apply.run a fake with the same methods.

Signals to auditd go to its main process only (--kill-whom=main): auditd(8)
documents SIGHUP (re-read auditd.conf) and SIGUSR1 (rotate now); a plugin
child of the unit would be killed by either.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from boxmunge.docker_run import DockerError, run as docker_run
from boxmunge.log_bounds.base import BoundsError, InvalidConfig

TIMEOUT_SECONDS = 120
_SBIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


ACTIVE_SETTLE_SECONDS = 3.0


class Host:
    def run(self, *argv: str) -> str:
        try:
            done = subprocess.run(list(argv), capture_output=True, text=True, check=False,
                                  timeout=TIMEOUT_SECONDS, env={"PATH": _SBIN_PATH})
        except (OSError, subprocess.TimeoutExpired) as e:
            raise BoundsError(f"`{' '.join(argv)}` could not run: {e}") from e
        if done.returncode != 0:
            raise BoundsError(f"`{' '.join(argv)}` failed (exit {done.returncode}): "
                              f"{(done.stderr or done.stdout).strip()}")
        return done.stdout

    def installed(self, command: str) -> bool:
        return shutil.which(command, path=_SBIN_PATH) is not None

    def restart(self, unit: str) -> None:
        self.run("systemctl", "restart", unit)

    def reload(self, unit: str) -> None:
        self.run("systemctl", "reload", unit)

    def signal_main(self, unit: str, signal: str) -> None:
        self.run("systemctl", "kill", "--kill-whom=main", f"--signal={signal}", unit)

    def crowdsec_check(self, config: Path) -> None:
        """`crowdsec -c <config> -t`: CrowdSec's own test of its configuration
        (config.yaml.local included). Raises InvalidConfig naming its first
        error line."""
        argv = ["crowdsec", "-c", str(config), "-t"]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, check=False,
                                  timeout=TIMEOUT_SECONDS, env={"PATH": _SBIN_PATH})
        except (OSError, subprocess.TimeoutExpired) as e:
            raise InvalidConfig(f"`{' '.join(argv)}` could not run: {e}") from e
        if done.returncode == 0:
            return
        said = next((line.strip() for line in (done.stderr + "\n" + done.stdout).splitlines()
                     if line.strip()), None)
        raise InvalidConfig(
            f"CrowdSec's configuration does not pass `crowdsec -t` (exit {done.returncode}): "
            + (said or "it printed nothing (with log_media: file it writes its error to "
                       "/var/log/crowdsec.log)"))

    def ensure_active(self, unit: str) -> None:
        """The unit is active now and still a few seconds later (a service
        that dies on its new configuration is caught). Raises BoundsError."""
        for attempt in range(2):
            if attempt:
                time.sleep(ACTIVE_SETTLE_SECONDS)
            try:
                self.run("systemctl", "is-active", "--quiet", unit)
            except BoundsError as e:
                raise BoundsError(f"{unit} is not active after boxmunge restarted or "
                                  f"signalled it; `sudo journalctl -u {unit}` says why") from e

    def restart_checked(self, unit: str) -> None:
        self.restart(unit)
        self.ensure_active(unit)

    def journal_rotate(self) -> None:
        self.run("journalctl", "--rotate")

    def fail2ban(self, *args: str) -> str:
        return self.run("fail2ban-client", *args)

    def docker_containers(self) -> list:
        """Every container (retention.docker_logs.ContainerLog), stopped ones too."""
        from boxmunge.retention.docker_logs import list_containers
        try:
            return list_containers()
        except (DockerError, OSError, ValueError, KeyError, TypeError) as e:
            raise BoundsError(f"cannot list the containers: {e}") from e

    def docker_root(self) -> str:
        """dockerd's data root (DockerRootDir: with userns-remap, its remapped one)."""
        return _docker(["docker", "info", "--format", "{{.DockerRootDir}}"]).decode().strip()

    def docker_log_lines(self, container_id: str, since: float, until: float) -> int:
        """How many lines `docker logs` gives for the container between two
        times (epoch seconds). Raises BoundsError when it fails."""
        return _docker(["docker", "logs", "--since", f"{since:.6f}", "--until",
                        f"{until:.6f}", container_id], both=True).count(b"\n")


def _docker(argv: list[str], *, both: bool = False) -> bytes:
    """A docker command's stdout (with `both`, stdout then stderr: `docker
    logs` writes a container's stderr lines there). Raises BoundsError."""
    try:
        done = docker_run(argv, capture=True, check=False, text=False)
    except DockerError as e:
        raise BoundsError(f"`{' '.join(argv)}` could not run: {e}") from e
    if done.returncode != 0:
        raise BoundsError(f"`{' '.join(argv)}` failed (exit {done.returncode}): "
                          f"{done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout + (done.stderr if both else b"")
