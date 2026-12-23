# SPDX-License-Identifier: Apache-2.0
"""The identity contract's rule for text people read: names and brand text.

Text is NFC-normalised, then counted, then refused if it holds a control
character or one of the invisible layout characters below, or nothing but
spaces and joiners. ZWNJ and ZWJ stay allowed inside text: Persian, Indic
scripts and emoji sequences need them.
"""
from __future__ import annotations

import unicodedata

_JOINERS = "\u200c\u200d"
_INVISIBLE = (
    (0x061C, 0x061C),  # Arabic letter mark
    (0x200B, 0x200B),  # zero-width space
    (0x200E, 0x200F),  # left-to-right and right-to-left marks
    (0x2028, 0x202E),  # line and paragraph separators, bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # byte-order mark
    (0xFFF9, 0xFFFB),  # interlinear annotation
)


def normalise(text: str) -> str:
    """The form the identity service counts, checks and stores."""
    return unicodedata.normalize("NFC", text)


def text_problem(text: str) -> str | None:
    """What the rule refuses in `text`, worded to follow its field's name, or None."""
    for char in text:
        point = ord(char)
        if unicodedata.category(char) == "Cc":
            return f"contains a control character (U+{point:04X})"
        if unicodedata.category(char) == "Cs":  # a YAML escape can make one; UTF-8 can't carry it
            return f"contains half of a character pair (U+{point:04X})"
        if any(first <= point <= last for first, last in _INVISIBLE):
            return f"contains an invisible character (U+{point:04X})"
    if all(char in _JOINERS or char.isspace() for char in text):
        return "has no visible character, only spaces or joiners"
    return None
