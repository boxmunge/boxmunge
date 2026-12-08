# SPDX-License-Identifier: Apache-2.0
"""Line editing and command history for the deploy shell's interactive prompt.

Python's input() edits the line (arrow keys, ctrl-r) only once readline has
been imported. Importing it can write terminal control sequences to stdout,
so it is imported here, and only when a person is at a terminal: the same
shell also carries scp and SFTP traffic, where one stray byte corrupts the
stream.

History is kept in the account's home, mode 0600, and saved after every line:
ssh sessions usually end on a hangup, not a clean exit. It holds what was typed
at the prompt, never a secret value (`secrets set` reads its value separately).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

HISTORY_LIMIT = 1000
HISTORY_NAME = ".boxmunge_history"


class ShellHistory:
    """Enable line editing and keep the prompt's history in `path`."""

    def __init__(self, path: Path) -> None:
        import readline  # deliberately late: see the module docstring
        self._readline = readline
        self._path = path
        self._saving = True
        readline.set_history_length(HISTORY_LIMIT)
        try:
            if path.exists():
                readline.read_history_file(str(path))
        except OSError as e:
            self._give_up(e)

    def _give_up(self, error: OSError) -> None:
        self._saving = False
        print(f"WARNING: command history will not be saved ({self._path}: {error}).",
              file=sys.stderr)

    def save(self) -> None:
        if not self._saving:
            return
        try:
            fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            self._readline.write_history_file(str(self._path))
        except OSError as e:
            self._give_up(e)


def open_history() -> ShellHistory | None:
    """History for a person at a terminal; None when stdin or stdout is not one."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return None
    return ShellHistory(Path.home() / HISTORY_NAME)
