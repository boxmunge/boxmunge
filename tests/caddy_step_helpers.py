# SPDX-License-Identifier: Apache-2.0
"""For the tests of the two Caddy install steps (bootstrap/caddy-issuer.sh and
caddy-acme-contact.sh): `timeout --foreground SECONDS COMMAND...` on a
development machine without one (macOS; Linux uses its own), and Ctrl-C."""
from __future__ import annotations

import fcntl
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

_SCRIPT = f"""#!{sys.executable}
import subprocess, sys
assert sys.argv[1] == "--foreground", sys.argv
proc = subprocess.Popen(sys.argv[3:])
try:
    sys.exit(proc.wait(timeout=float(sys.argv[2])))
except subprocess.TimeoutExpired:
    proc.terminate()
    proc.wait()
    sys.exit(124)
"""


def provide_timeout(bin_dir: Path) -> None:
    if shutil.which("timeout") is None:
        command = bin_dir / "timeout"
        command.write_text(_SCRIPT)
        command.chmod(0o755)


def interrupt(script: Path, env: dict[str, str], at: Path) -> int:
    """Run `script`, press Ctrl-C once its docker call has made the file `at`,
    and return its exit code when nothing holds the Caddy lock any more."""
    proc = subprocess.Popen(["bash", str(script)], env=env, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 20
    while not at.exists():
        assert proc.poll() is None and time.monotonic() < deadline, "the docker call was never made"
        time.sleep(0.02)
    os.killpg(proc.pid, signal.SIGINT)      # what a terminal sends
    code = proc.wait(timeout=20)
    deadline = time.monotonic() + 10        # the call may end just after the script
    with open(Path(env["BOXMUNGE_ROOT"]) / "state" / ".caddy.lock") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return code
            except BlockingIOError:
                assert time.monotonic() < deadline, "the docker call still holds the lock"
                time.sleep(0.02)
