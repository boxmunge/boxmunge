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
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.access_helpers import OWNER, OWNER_KEY

pytestmark = pytest.mark.usefixtures("owner_session")

PROMPT = b"boxmunge> "
UP, DOWN, CTRL_R, CTRL_D = b"\x1b[A", b"\x1b[B", b"\x12", b"\x04"

_CHILD = (
    "import boxmunge.access.caller as caller\n"
    "from boxmunge.access.session import SessionIdentity\n"
    f"owner = SessionIdentity({OWNER!r}, 'owner', {OWNER_KEY!r}, 'ssh', 'laptop', None, (), {{}}, None)\n"
    "caller.resolve_session = lambda *a, **k: owner\n"
    "import boxmunge.shell as s\n"
    "s._shell_banner = lambda: 'banner'\n"
    "s.interactive_loop()\n"
)
# Commands "run" without needing a server: only what was typed matters.
_CHILD_STUB = _CHILD.replace(
    "s.interactive_loop()", "s.run_command = lambda c, a: 0\ns.interactive_loop()")


def _env(home: Path) -> dict[str, str]:
    return {"HOME": str(home), "TERM": "xterm", "PATH": os.environ["PATH"],
            "PYTHONPATH": os.pathsep.join(sys.path)}


class _Session:
    """The prompt on a pseudo-terminal."""

    def __init__(self, home: Path, child: str = _CHILD) -> None:
        self.pid, self.fd = pty.fork()
        if self.pid == 0:  # child
            os.chdir(home)
            os.execve(sys.executable, [sys.executable, "-c", child], _env(home))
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
        done = 0
        for _ in range(50):  # the child may still be exiting when its output ends
            done, _status = os.waitpid(self.pid, os.WNOHANG)
            if done:
                break
            time.sleep(0.1)
        if not done:  # ctrl-d does not end a prompt that still holds text
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
            raise AssertionError(f"the prompt did not exit; output: {self.out!r}")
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


@pytest.mark.parametrize("line", [
    "secrets set myapp KEY=hunter2",
    "secrets  set myapp 'KEY=two words'",
    "--json secrets set myapp KEY=v",
    "add-git-project app https://user:tok3n@example.com/o/r.git",
    "add-git-project app https://tok3n@example.com/o/r.git",
    'secrets set myapp "KEY=unterminated',
    "secrets set app DB_PASSWORD hunter2",  # the value as a separate argument
    "SECRETS set app K=v",
    '"secrets set app K=v',  # an unclosed leading quote
    "status;secrets set app K=v",  # one word for the shell, so one unknown command
    "secrets;set app K=v",
    "status|secrets set app K=v",
    "status&&secrets set app K=v",
    "echo $secrets set app K=v",
    "add-git-project a 'https://u:t@h/r",
])
def test_lines_that_carry_a_secret_are_recognised(line: str) -> None:
    from boxmunge.shell_history import carries_a_secret
    assert carries_a_secret(line)


@pytest.mark.parametrize("line", [
    "secrets list myapp", "status",
    "add-git-project app git@example.com:o/r.git",
    "add-git-project app https://example.com/o/r.git",
])
def test_ordinary_lines_are_kept(line: str) -> None:
    from boxmunge.shell_history import carries_a_secret
    assert not carries_a_secret(line)


@pytest.mark.parametrize("secret_line,secret", [
    ("secrets set myapp KEY=hunter2", "hunter2"),
    ("add-git-project app https://user:tok3n@example.com/r.git", "tok3n"),
])
def test_a_secret_is_never_recalled_or_saved(home: Path, secret_line: str, secret: str) -> None:
    s = _Session(home, _CHILD_STUB)
    s.type(b"alpha\r")
    s.type(secret_line.encode() + b"\r")
    s.type(UP + b"\r")  # recalls alpha: the secret line was dropped from history
    text = s.finish()
    assert text.count("boxmunge> alpha") == 2
    assert secret not in (home / ".boxmunge_history").read_text()


def test_blank_lines_do_not_touch_history(home: Path) -> None:
    s = _Session(home)
    s.type(b"alpha\r")
    s.type(b"\r")
    s.type(UP + b"\r")
    assert s.finish().count("Unknown command 'alpha'") == 2


def test_bracketed_paste_is_off(home: Path) -> None:
    # With it on, readline asks the terminal to wrap pastes, and a multi-line
    # paste then arrives as ONE line: the later commands are silently lost.
    # CPython already turns it off, so this passes with our own setting removed;
    # it fails if paste is forced on, and guards against that default changing.
    s = _Session(home)
    s.type(b"alpha\r")
    assert b"\x1b[?2004h" not in s.out
    s.finish()


def test_two_pasted_lines_both_run(home: Path) -> None:
    # Act as a terminal does: wrap a paste in markers only if asked to, which
    # readline does (\x1b[?2004h) when bracketed paste is on. Wrapped, the paste
    # arrives as one line and the later commands are lost. Like the test above,
    # it passes without our setting and fails if paste is forced on.
    s = _Session(home)
    paste = b"alpha\rbeta\r"
    if b"\x1b[?2004h" in s.out:
        paste = b"\x1b[200~" + paste + b"\x1b[201~"
    s.type(paste, then_prompts=3)
    text = s.finish()
    assert "Unknown command 'alpha'" in text and "Unknown command 'beta'" in text


def test_a_user_inputrc_is_not_read(home: Path) -> None:
    # Hook code runs as the deploy account and can write ~/.inputrc.
    (home / ".inputrc").write_text('"\\C-t": "injected-by-inputrc"\n')
    s = _Session(home)
    s.type(b"\x14\r")
    assert "injected-by-inputrc" not in s.finish()


def test_a_history_symlink_is_not_followed(home: Path, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("do-not-touch\n")
    (home / ".boxmunge_history").symlink_to(target)
    s = _Session(home)
    s.type(UP + b"\r")  # would recall the target's line had it been read
    text = s.finish()
    assert target.read_text() == "do-not-touch\n"
    assert text.count("history will not be saved") == 1
    assert "Unknown command 'do-not-touch'" not in text


def test_a_history_symlink_planted_mid_session_is_not_written_through(
        home: Path, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("do-not-touch\n")
    s = _Session(home)
    s.type(b"alpha\r")
    (home / ".boxmunge_history").unlink()
    (home / ".boxmunge_history").symlink_to(target)
    s.type(b"beta\r")
    text = s.finish()
    assert target.read_text() == "do-not-touch\n"
    assert text.count("history will not be saved") == 1


def test_a_history_that_is_not_a_regular_file_is_refused(home: Path) -> None:
    os.mkfifo(home / ".boxmunge_history")  # opening it for writing would block
    s = _Session(home)
    s.type(b"alpha\r")
    assert s.finish().count("history will not be saved") == 1


def test_secret_lines_already_in_the_file_are_not_loaded(home: Path) -> None:
    (home / ".boxmunge_history").write_text("alpha\nsecrets set app K=hunter2\n")
    s = _Session(home, _CHILD_STUB)
    s.type(UP + b"\r")  # recalls alpha: the secret line was skipped
    text = s.finish()
    assert "hunter2" not in text
    assert "hunter2" not in (home / ".boxmunge_history").read_text()


def test_a_secret_typed_into_a_recalled_line_never_reaches_the_file(home: Path) -> None:
    # readline keeps edits made to a recalled entry when you move away from it.
    s = _Session(home, _CHILD_STUB)
    s.type(b"alpha\r")
    os.write(s.fd, UP + b"\x15secrets set app K=hunter2" + DOWN)
    s.type(b"beta\r")
    s.finish()
    assert "hunter2" not in (home / ".boxmunge_history").read_text()
