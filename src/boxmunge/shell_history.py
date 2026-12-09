# SPDX-License-Identifier: Apache-2.0
"""Line editing and command history for the deploy shell's interactive prompt.

Python's input() edits the line (arrow keys, ctrl-r) only once readline has
been imported. Importing it can write terminal control sequences to stdout,
so it is imported here, and only when a person is at a terminal: the same
shell also carries scp and SFTP traffic, where one stray byte corrupts the
stream.

readline is kept to line editing and nothing else:
  * ~/.inputrc is not read (INPUTRC=/dev/null): project hook code runs as this
    account and can write it, and a key binding is a way to type for the user;
  * bracketed paste is off: with it on, a multi-line paste arrives as one line
    and every command after the first is lost without a word;
  * completion is off: its filename fallback would list directories this
    restricted prompt never shows.

History is kept in the account's home, mode 0600, and saved after every line:
ssh sessions usually end on a hangup, not a clean exit. Project hooks run as
this account and can read the file, so a line that carries a secret
(`secrets set APP KEY=value`, a URL with credentials) is dropped from history,
in memory and on disk. Everything else typed at the prompt is kept. A host that
audits writes under /home will log one event per typed line.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import sys
from pathlib import Path

from boxmunge.safe_text import without_credentials

HISTORY_LIMIT = 1000
HISTORY_NAME = ".boxmunge_history"


def carries_a_secret(line: str) -> bool:
    """True for a line that may hold a secret value: a `secrets` word with `set`
    or an `=`, or a URL with a user name or password in it. Judged on what the
    words could mean, not on whether the shell would accept the line: a line
    the shell refuses (an unclosed quote, odd case) was still typed, and still
    holds what was typed. An unparsable line is split on whitespace and quotes."""
    try:
        words = shlex.split(line)
    except ValueError:
        words = [w for w in re.split(r"""[\s'"]+""", line) if w]
    # The shell takes `a;b` as one unknown word, but what was typed is still a
    # secrets command: split on the characters a shell would treat as joiners.
    folded = {p.casefold() for w in words for p in re.split(r"[;|&$]+", w) if p}
    if "secrets" in folded and ("set" in folded or "=" in line):
        return True
    return any(without_credentials(w) != w for w in words)


class ShellHistory:
    """Enable line editing and keep the prompt's history in `path`."""

    def __init__(self, path: Path) -> None:
        saved_inputrc = os.environ.get("INPUTRC")
        os.environ["INPUTRC"] = os.devnull  # read while readline is imported
        try:
            import readline  # deliberately late: see the module docstring
        finally:
            if saved_inputrc is None:
                del os.environ["INPUTRC"]
            else:
                os.environ["INPUTRC"] = saved_inputrc
        self._readline = readline
        self._path = path
        self._saving = True
        if "libedit" not in (readline.__doc__ or ""):  # GNU readline; libedit has no such options
            readline.parse_and_bind("set enable-bracketed-paste off")
            readline.parse_and_bind("set disable-completion on")
            # Edits made to a recalled entry otherwise stay in it: a secret
            # typed there and then abandoned would be saved with the history.
            readline.parse_and_bind("set revert-all-at-newline on")
        readline.set_completer(lambda text, state: None)
        readline.set_history_length(HISTORY_LIMIT)
        try:
            self._load()
        except Exception as e:  # history is a convenience: say so and carry on
            self._give_up(e)

    def _load(self) -> None:
        try:
            fd = os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return
        with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise OSError("not a regular file")
            for line in f.read().splitlines()[-HISTORY_LIMIT:]:
                if line and not carries_a_secret(line):
                    self._readline.add_history(line)

    def _give_up(self, error: Exception) -> None:
        self._saving = False
        print(f"WARNING: command history will not be saved ({self._path}: {error}).",
              file=sys.stderr)

    def record(self, line: str) -> None:
        """Called after input() returned `line`, which readline has just added."""
        if not line.strip():
            return
        if carries_a_secret(line):
            self._readline.remove_history_item(self._readline.get_current_history_length() - 1)
        self._save()

    def _save(self) -> None:
        if not self._saving:
            return
        try:
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                         0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                count = self._readline.get_current_history_length()
                for i in range(max(1, count - HISTORY_LIMIT + 1), count + 1):
                    item = self._readline.get_history_item(i)
                    if not carries_a_secret(item):  # second layer: never written
                        f.write(item + "\n")
        except Exception as e:
            self._give_up(e)


def open_history() -> ShellHistory | None:
    """History for a person at a terminal; None when stdin or stdout is not one,
    or when readline is unavailable (said once; the prompt still works)."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    try:
        return ShellHistory(Path.home() / HISTORY_NAME)
    except ImportError as e:
        print(f"WARNING: line editing and history are unavailable ({e}).", file=sys.stderr)
        return None
