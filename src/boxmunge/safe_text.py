# SPDX-License-Identifier: Apache-2.0
"""Text from outside boxmunge, made safe to show where a person or an agent reads it.

A container, a hook, a smoke script, a TLS client or a remote answer can
write terminal escape sequences, bidirectional or other format characters,
text that looks like boxmunge's own lines, or Textual markup. The functions
here return text that holds none of those and is bounded in length.

  clean         multi-line text; newlines and tabs kept.
  line          the text as one line (see printable_text.one_line).
  clean_json    every string in a JSON-like value, as clean.
  tui           text for a Textual widget that parses markup.
  without_credentials   a URL as it may be logged: no user name or password.

boxmunge's own coloured output is never passed through these: they are
applied to the untrusted part of a message, or at the boundary that carries
only such text (the log's console line, an alert, an MCP result).
"""
from __future__ import annotations

import re
import urllib.parse
from typing import Any

from boxmunge.printable_text import one_line

DEFAULT_LIMIT = 4096
MCP_STRING_LIMIT = 16384
_MARK = "..."

# An OSC string (to BEL or ST), a CSI sequence, a DCS/PM/APC/SOS string, or
# any other two-character escape.
_ESCAPE_SEQUENCE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[ -~]?"
)


def _without_escape_sequences(text: str) -> str:
    return _ESCAPE_SEQUENCE.sub("", text)


def clean(text: str, limit: int | None = DEFAULT_LIMIT) -> str:
    """*text* without escape sequences and without any character that is not
    printable, newlines and tabs apart, cut to *limit* characters (a cut one
    ends in "..."; None: not cut)."""
    if limit is not None and limit < len(_MARK) + 1:
        raise ValueError(f"clean keeps at least {len(_MARK) + 1} characters, not {limit}")
    kept = "".join(c for c in _without_escape_sequences(text) if c in "\n\t" or c.isprintable())
    return kept if limit is None or len(kept) <= limit else kept[:limit - len(_MARK)] + _MARK


def line(text: str, limit: int = 300) -> str:
    """*text* as one printable line of at most *limit* characters."""
    return one_line(_without_escape_sequences(text), limit)


def clean_json(value: Any, limit: int = MCP_STRING_LIMIT) -> Any:
    """*value* with every string (keys included) passed through clean."""
    if isinstance(value, str):
        return clean(value, limit)
    if isinstance(value, dict):
        return {(clean(k, limit) if isinstance(k, str) else k): clean_json(v, limit)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_json(v, limit) for v in value]
    return value


def without_credentials(url: str) -> str:
    """*url* with the user name and password of a scheme://user:secret@host/
    address removed. An scp-style address (user@host:path) or a path has none."""
    parts = urllib.parse.urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()


def tui(text: str, limit: int = DEFAULT_LIMIT) -> str:
    """*text* cleaned, with its Textual markup escaped so a widget shows it as typed."""
    from textual.markup import escape
    return escape(clean(text, limit))
