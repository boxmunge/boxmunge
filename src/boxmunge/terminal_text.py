# SPDX-License-Identifier: Apache-2.0
"""Text from outside boxmunge, made safe to print to an operator's terminal.

Captured build output, or a file the deploy user can write, may hold an
escape sequence (an OSC 52 clipboard write, a title change) or a newline
that forges a line of boxmunge's own output. upgrade_shim.printable drops
such characters and keeps newlines; a line printed for the operator to
read keeps them visible instead, escaped as Python writes them.
"""
from __future__ import annotations


def escape_controls(text: str) -> str:
    """*text* on one line: each non-printable character (C0 and C1 controls,
    DEL, newline, bidi and other format characters) as its escape, \\x1b, \\n."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii")
                   for c in text)
