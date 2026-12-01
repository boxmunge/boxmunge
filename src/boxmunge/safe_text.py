# SPDX-License-Identifier: Apache-2.0
"""Text from outside boxmunge, made safe to show where a person or an agent reads it.

A container, a hook, a smoke script, a TLS client or a remote answer can
write terminal escape sequences, bidirectional or other format characters,
text that looks like boxmunge's own lines, or Textual markup. The functions
here return text that holds none of those and is bounded in length.

  clean         multi-line text; newlines and tabs kept.
  line          the text as one line.
  clean_json    every string in a JSON-like value, as clean.
  tui           text for a Textual widget that parses markup.
  without_credentials   a URL as it may be logged: no user name or password.

boxmunge's own coloured output is never passed through these: they are
applied to the untrusted part of a message, or at the boundary that carries
only such text (the log's console line, an alert, an MCP result).
"""
from __future__ import annotations

import re
import unicodedata
import urllib.parse
from typing import Any

DEFAULT_LIMIT = 4096
MCP_STRING_LIMIT = 16384
# Room kept for the marker a cut text ends in: "[truncated, N chars omitted]".
_MARKER_ROOM = 40
MIN_LIMIT = 2 * _MARKER_ROOM
# Format characters that join or shape text (emoji sequences, Persian and
# Indic scripts) and are kept; every other format character, the
# bidirectional controls among them, is dropped.
_JOINERS = "\u200c\u200d"

# An OSC string (to BEL or ST), a CSI sequence, a DCS/PM/APC/SOS string, or
# any other two-character escape.
_ESCAPE_SEQUENCE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b\[[0-?]*[ -/]*[@-~]?"
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[ -~]?"
)


def _visible(c: str) -> str:
    """*c* as shown: a space separator as a plain space, newlines, tabs and
    printable characters and joiners as they are, anything else as nothing."""
    if c in "\n\t" or c in _JOINERS or (c.isprintable() and c != " "):
        return c
    if c == " " or unicodedata.category(c) == "Zs":
        return " "
    return ""


def _marked(text: str, limit: int) -> str:
    """*text* cut to *limit* characters, ending in how much was omitted."""
    keep = limit - _MARKER_ROOM
    return f"{text[:keep]}[truncated, {len(text) - keep} chars omitted]"


def clean(text: str, limit: int | None = DEFAULT_LIMIT) -> str:
    """*text* without escape sequences and without any character that is not
    printable, newlines and tabs apart (a space separator becomes a space; a
    zero-width joiner stays), cut to *limit* characters (a cut one ends in
    "[truncated, N chars omitted]"; None: not cut)."""
    if limit is not None and limit < MIN_LIMIT:
        raise ValueError(f"clean keeps at least {MIN_LIMIT} characters, not {limit}")
    text = _ESCAPE_SEQUENCE.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    kept = "".join(_visible(c) for c in text)
    return kept if limit is None or len(kept) <= limit else _marked(kept, limit)


def line(text: str, limit: int = 300) -> str:
    """*text* as one clean line of at most *limit* characters (a cut one
    ends in "...")."""
    if limit < 4:
        raise ValueError(f"line keeps at least 4 characters, not {limit}")
    one = " ".join(clean(text, None).split())
    return one if len(one) <= limit else one[:limit - 3] + "..."


def clean_json(value: Any, limit: int = MCP_STRING_LIMIT) -> Any:
    """*value* with every string (keys included) passed through clean.
    Raises ValueError when two keys of a dict are the same once cleaned."""
    if isinstance(value, str):
        return clean(value, limit)
    if isinstance(value, dict):
        cleaned = {(clean(k, limit) if isinstance(k, str) else k): clean_json(v, limit)
                   for k, v in value.items()}
        if len(cleaned) != len(value):
            raise ValueError("two keys are the same once their control characters are removed")
        return cleaned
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
