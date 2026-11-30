# SPDX-License-Identifier: Apache-2.0
"""Text from outside the box, made safe to print or push.

A registry, cosign or Docker writes error text the box relays to the
operator's terminal and nightly push. That text is not the box's: a
registry's error message can hold newlines (a forged "applied" line in the
push) or terminal control sequences. `printable` drops every character but
printable ones and newlines; `one_line` also folds every run of whitespace
(newlines included) into one space and keeps at most `limit` characters.
"""
from __future__ import annotations


def printable(text: str) -> str:
    """`text` with every character but printable ones and newlines dropped."""
    return "".join(c for c in text if c == "\n" or c.isprintable())


def one_line(text: str, limit: int) -> str:
    """`text` as one printable line of at most `limit` characters (a cut
    one ends in "...")."""
    if limit < 4:
        raise ValueError(f"one_line keeps at least 4 characters, not {limit}")
    line = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return line if len(line) <= limit else line[:limit - 3] + "..."


def first_line(text: str, limit: int = 300) -> str:
    """The first line of `text`, as one_line; "(no detail)" when empty."""
    head = text.strip().split("\n")[0] if text.strip() else ""
    return one_line(head, limit) or "(no detail)"
