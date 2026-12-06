# SPDX-License-Identifier: Apache-2.0
"""Put the local terminal back after a full-screen program ran on the server.

A full-screen program (the server's `console`) switches the terminal into
modes with escape sequences it writes through ssh. If the program or the
connection dies uncleanly it never switches them off, and the terminal is
left reporting mouse movement as typed characters. This is cleanup for that
case; a program that exited cleanly has already done all of it, and each
sequence below is a no-op for a mode that is not on (see the note on
?1049l below for the one left out).
"""

from __future__ import annotations

from typing import IO

# Mouse reporting (X10 click, button-drag, any-motion, SGR and urxvt
# encodings) and bracketed paste, then show the cursor and reset attributes.
# Not the alternate screen (?1049l): it is not a no-op when that screen is
# already off, it restores the saved cursor position, so after a refusal or
# an ssh error the next prompt would be drawn over the message. A console
# that died while on the alternate screen leaves it; `reset` clears that.
_MODES_OFF = (1000, 1002, 1003, 1006, 1015, 2004)


def reset_sequence() -> bytes:
    off = "".join(f"\x1b[?{mode}l" for mode in _MODES_OFF)
    return (off + "\x1b[?25h\x1b[0m").encode("ascii")


def restore_terminal(stream: IO[str]) -> None:
    """Write the reset to `stream` when it is a terminal; a pipe or file
    (`boxmunge remote console > log`) gets nothing."""
    if stream is not None and stream.isatty():
        stream.write(reset_sequence().decode("ascii"))
        stream.flush()
