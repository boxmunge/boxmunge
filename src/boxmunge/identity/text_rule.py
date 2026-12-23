# SPDX-License-Identifier: Apache-2.0
"""The identity contract's rule for text people read: names and brand text.

Text is NFC-normalised, then counted, then refused if it holds a control
character or one of the invisible layout characters below, or no character a
reader can see. ZWNJ, ZWJ, variation selectors and the other blank characters
stay allowed beside visible text: Persian, Indic scripts and emoji need some.
"""
from __future__ import annotations

import unicodedata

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
# Unicode's Default_Ignorable_Code_Point, plus U+2800 (blank braille); the Hangul fillers
# U+115F, U+1160, U+3164 and U+FFA0 are in the property. Whitespace is tested separately.
_BLANK = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x2800, 0x2800),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)


def _within(point: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(first <= point <= last for first, last in ranges)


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
            return (f"contains half of a character pair (U+{point:04X}); "
                    "type the character itself, not its \\u escape")
        if _within(point, _INVISIBLE):
            return f"contains an invisible character (U+{point:04X})"
    if all(char.isspace() or _within(ord(char), _BLANK) for char in text):
        return "has no visible character, only spaces or blank ones"
    return None
