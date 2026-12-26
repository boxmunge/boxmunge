# SPDX-License-Identifier: Apache-2.0
"""coreutils' `timeout --foreground SECONDS COMMAND...` for the scripts that
need it, on a development machine without one (macOS). Linux uses its own."""
from __future__ import annotations

import shutil
import sys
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
