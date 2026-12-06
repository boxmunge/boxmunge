# SPDX-License-Identifier: Apache-2.0
"""run_as_deploy leaves nothing running once it gives up on a command."""
import os
import subprocess
import time
from pathlib import Path

import pytest

from boxmunge.as_deploy import run_as_deploy


def test_a_timeout_kills_everything_the_command_started(tmp_path: Path) -> None:
    # The timeout leaves the shell ample time to start its child, also on a
    # machine whose every CPU is busy running the suite in parallel.
    with pytest.raises(subprocess.TimeoutExpired):
        run_as_deploy(["sh", "-c", "sleep 300 & echo $! > child.pid; wait"], tmp_path,
                      supplementary_groups=False, timeout=10)
    child = int((tmp_path / "child.pid").read_text())
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    pytest.fail(f"the command's child {child} outlived its timeout")


def test_check_false_returns_a_failing_result(tmp_path: Path) -> None:
    result = run_as_deploy(["sh", "-c", "echo out; echo err >&2; exit 3"], tmp_path,
                           supplementary_groups=False, check=False)
    assert (result.returncode, result.stdout, result.stderr) == (3, "out\n", "err\n")


def test_a_bounded_read_stops_a_command_past_its_limit(tmp_path: Path) -> None:
    from boxmunge.as_deploy import OverLimit, read_as_deploy
    started = time.monotonic()
    with pytest.raises(OverLimit, match="more than 4096 bytes"):
        read_as_deploy(["yes"], tmp_path, supplementary_groups=False, limit=4096, timeout=30)
    assert time.monotonic() - started < 10   # stopped, not run to the timeout


def test_a_bounded_read_returns_output_within_its_limit(tmp_path: Path) -> None:
    from boxmunge.as_deploy import read_as_deploy
    result = read_as_deploy(["sh", "-c", "printf abc; echo oops >&2; exit 3"], tmp_path,
                            supplementary_groups=False, limit=3, timeout=30)
    assert (result.returncode, result.stdout, result.stderr) == (3, b"abc", "oops\n")


def test_a_bounded_read_times_out(tmp_path: Path) -> None:
    from boxmunge.as_deploy import read_as_deploy
    with pytest.raises(subprocess.TimeoutExpired):
        read_as_deploy(["sleep", "30"], tmp_path, supplementary_groups=False, limit=10,
                       timeout=0.5)
