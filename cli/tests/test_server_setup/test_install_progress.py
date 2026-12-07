# SPDX-License-Identifier: Apache-2.0
"""run_with_progress: a bar that is visibly alive during a slow step."""

import io
import sys

from boxmunge_cli.server_setup.install import run_with_progress


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def _script(body: str) -> list[str]:
    return [sys.executable, "-u", "-c", "import time\n" + body]


STEPS = """
print('##BOXMUNGE:STEP:1:3:Preparing')
time.sleep(0.5)
print('##BOXMUNGE:STEP:2:3:Slow: step')
time.sleep(1.3)
print('##BOXMUNGE:STEP:3:3:Finishing')
"""


def test_starting_line_shown_before_any_marker() -> None:
    out = io.StringIO()
    assert run_with_progress(_script("time.sleep(0.3)"), out=out, tick=0.05) == 0
    assert out.getvalue().startswith("Starting the installer on the server")


def test_non_terminal_prints_step_lines_and_heartbeats_without_cr() -> None:
    out = io.StringIO()
    assert run_with_progress(_script(STEPS), out=out, tick=0.05, heartbeat=0.4) == 0
    text = out.getvalue()
    assert "\r" not in text
    for desc in ("Preparing", "Slow: step", "Finishing"):
        assert text.count(desc + "...") >= 1
    assert "still working: Slow: step" in text


def test_terminal_redraws_the_bar_with_elapsed_time() -> None:
    out = _Tty()
    assert run_with_progress(_script(STEPS), out=out, tick=0.1, heartbeat=30) == 0
    text = out.getvalue()
    assert "\r" in text and "100%" in text
    assert "1s" in text  # the slow step's timer advanced past a second


def test_failure_still_dumps_the_whole_log_and_returns_1(capsys) -> None:
    out = io.StringIO()
    body = "print('##BOXMUNGE:STEP:1:3:Preparing')\nprint('boom detail')\nraise SystemExit(3)"
    assert run_with_progress(_script(body), out=out, tick=0.05) == 1
    err = capsys.readouterr().err
    assert "Server setup failed" in err and "boom detail" in err


def test_last_lines_are_not_lost_at_exit() -> None:
    out = io.StringIO()
    body = "print('##BOXMUNGE:STEP:1:2:One')\nprint('##BOXMUNGE:STEP:2:2:Two', end='')"
    assert run_with_progress(_script(body), out=out, tick=0.05) == 0
    assert "Two..." in out.getvalue()
