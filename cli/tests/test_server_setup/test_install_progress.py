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
time.sleep(2.5)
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


def test_terminal_draws_the_starting_line_at_once() -> None:
    out = _Tty()
    run_with_progress(_script("time.sleep(0.3)"), out=out, tick=5)
    assert "Starting the installer on the server" in out.getvalue()


def test_terminal_redraw_erases_the_previous_line() -> None:
    out = _Tty()
    run_with_progress(_script(STEPS), out=out, tick=0.1)
    text = out.getvalue()
    assert text.count("\r") == text.count("\r\x1b[K") > 1


def test_terminal_line_is_truncated_to_the_terminal_width(monkeypatch) -> None:
    monkeypatch.setenv("COLUMNS", "30")
    out = _Tty()
    run_with_progress(_script(STEPS), out=out, tick=0.1)
    segments = [s.removeprefix("\x1b[K") for s in out.getvalue().split("\r")[1:]]
    assert max(len(s.rstrip("\n")) for s in segments) <= 29


def test_undecodable_output_does_not_hang_or_crash(capsys) -> None:
    body = ("import sys\nsys.stdout.buffer.write(b'\\xff\\xfe bad bytes\\n')\n"
            "sys.stdout.flush()\nraise SystemExit(2)")
    assert run_with_progress(_script(body), out=io.StringIO(), tick=0.05) == 1
    assert "bad bytes" in capsys.readouterr().err


def test_last_lines_are_not_lost_at_exit() -> None:
    out = io.StringIO()
    body = "print('##BOXMUNGE:STEP:1:2:One')\nprint('##BOXMUNGE:STEP:2:2:Two', end='')"
    assert run_with_progress(_script(body), out=out, tick=0.05) == 0
    assert "Two..." in out.getvalue()
