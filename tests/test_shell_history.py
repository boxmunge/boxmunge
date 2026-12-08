# SPDX-License-Identifier: Apache-2.0
"""Arrow keys and ctrl-r in the deploy shell's interactive prompt.

These run the real prompt in a child process on a pseudo-terminal: whether
`input()` does line editing depends on the terminal and on readline having
been imported, which a mock cannot show. "Unknown command 'x'" is the visible
effect of running a typed line, so counting it counts executions.
"""

import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

PROMPT = b"boxmunge> "
UP, CTRL_R, CTRL_D = b"\x1b[A", b"\x12", b"\x04"

_CHILD = (
    "import boxmunge.shell as s\n"
    "s._shell_banner = lambda: 'banner'\n"
    "s.interactive_loop()\n"
)


def _env(home: Path) -> dict[str, str]:
    return {"HOME": str(home), "TERM": "xterm", "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(sys.path)}


class _Session:
    """The prompt on a pseudo-terminal."""

    def __init__(self, home: Path) -> None:
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # child
            os.execve(sys.executable, [sys.executable, "-c", _CHILD], _env(home))
        self.out = b""
        self.wait_for_prompts(1)

    def wait_for_prompts(self, count: int) -> None:
        deadline = time.monotonic() + 15
        while self.out.count(PROMPT) < count:
            if time.monotonic() > deadline:
                raise AssertionError(f"no prompt #{count}; output so far: {self.out!r}")
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    chunk = os.read(self.fd, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                self.out += chunk

    def type(self, data: bytes, then_prompts: int | None = None) -> None:
        before = self.out.count(PROMPT)
        os.write(self.fd, data)
        self.wait_for_prompts(before + 1 if then_prompts is None else then_prompts)

    def finish(self) -> str:
        os.write(self.fd, CTRL_D)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                if select.select([self.fd], [], [], 0.2)[0]:
                    chunk = os.read(self.fd, 4096)
                    if not chunk:
                        break
                    self.out += chunk
            except OSError:
                break
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        return self.out.decode(errors="replace")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    h.mkdir()
    return h


def test_up_arrow_recalls_the_previous_command(home: Path) -> None:
    s = _Session(home)
    s.type(b"alpha\r")
    s.type(UP + b"\r")
    assert s.finish().count("Unknown command 'alpha'") == 2


def test_ctrl_r_finds_an_earlier_command(home: Path) -> None:
    s = _Session(home)
    s.type(b"alpha\r")
    s.type(b"beta\r")
    s.type(CTRL_R + b"alp\r")
    text = s.finish()
    assert text.count("Unknown command 'alpha'") == 2
    assert text.count("Unknown command 'beta'") == 1


def test_history_survives_to_the_next_session(home: Path) -> None:
    first = _Session(home)
    first.type(b"alpha\r")
    first.finish()
    second = _Session(home)
    second.type(UP + b"\r")
    assert second.finish().count("Unknown command 'alpha'") == 1


def test_history_is_private_to_the_account(home: Path) -> None:
    s = _Session(home)
    s.type(b"alpha\r")
    s.finish()
    [path] = [p for p in home.iterdir() if "history" in p.name]
    assert path.stat().st_mode & 0o777 == 0o600


def test_history_is_trimmed(home: Path) -> None:
    from boxmunge.shell_history import HISTORY_LIMIT
    path = home / ".boxmunge_history"
    path.write_text("".join(f"old{i}\n" for i in range(HISTORY_LIMIT + 50)))
    s = _Session(home)
    s.type(b"alpha\r")
    s.finish()
    assert len(path.read_text().splitlines()) <= HISTORY_LIMIT


def test_unwritable_history_warns_once_and_the_shell_keeps_working(home: Path) -> None:
    (home / ".boxmunge_history").mkdir()  # a directory cannot be a history file
    s = _Session(home)
    s.type(b"alpha\r")
    s.type(b"beta\r")
    text = s.finish()
    assert text.count("history will not be saved") == 1
    assert text.count("Unknown command 'alpha'") == 1 and "Unknown command 'beta'" in text


def test_without_a_terminal_no_escape_sequences_are_written(home: Path) -> None:
    # Piped stdin (a script, an agent): readline must not even be imported, as
    # it can write terminal control sequences that corrupt a protocol stream.
    code = _CHILD + "import sys\nprint('readline' in sys.modules)\n"
    result = subprocess.run([sys.executable, "-c", code], input="alpha\n", text=True,
                            capture_output=True, env=_env(home), check=False)
    assert "\x1b" not in result.stdout + result.stderr
    assert result.stdout.strip().endswith("False")
    assert not [p for p in home.iterdir() if "history" in p.name]
