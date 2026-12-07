# SPDX-License-Identifier: Apache-2.0
"""The service commands a run issues: systemctl, journalctl, fail2ban-client.

Each raises BoundsError naming the command and its error output. Tests hand
apply.run a fake with the same methods.

Signals to auditd go to its main process only (--kill-whom=main): auditd(8)
documents SIGHUP (re-read auditd.conf) and SIGUSR1 (rotate now); a plugin
child of the unit would be killed by either.
"""
from __future__ import annotations

import shutil
import subprocess

from boxmunge.log_bounds.base import BoundsError

TIMEOUT_SECONDS = 120
_SBIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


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

    def journal_rotate(self) -> None:
        self.run("journalctl", "--rotate")

    def fail2ban(self, *args: str) -> str:
        return self.run("fail2ban-client", *args)
