# SPDX-License-Identifier: Apache-2.0
"""The identity contract's rule for text people read: names and brand text.

Text is NFC-normalised, then counted, then refused if it holds a control
character or one of the invisible layout characters below. ZWNJ, ZWJ, LRM and
RLM stay allowed: Persian, Indic scripts and emoji sequences need them.
"""
from __future__ import annotations

import unicodedata

_INVISIBLE = (
    (0x200B, 0x200B),  # zero-width space
    (0x2028, 0x202E),  # line and paragraph separators, bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # byte-order mark
    (0xFFF9, 0xFFFB),  # interlinear annotation
)


def normalise(text: str) -> str:
    """The form the identity service counts, checks and stores."""
    return unicodedata.normalize("NFC", text)


def refused_character(text: str) -> str | None:
    """The first character the rule refuses, described for a person, or None."""
    for char in text:
        point = ord(char)
        if unicodedata.category(char) == "Cc":
            return f"a control character (U+{point:04X})"
        if unicodedata.category(char) == "Cs":  # a YAML escape can make one; UTF-8 can't carry it
            return f"half of a character pair (U+{point:04X})"
        if any(first <= point <= last for first, last in _INVISIBLE):
            return f"an invisible character (U+{point:04X})"
    return None
