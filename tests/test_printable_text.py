# SPDX-License-Identifier: Apache-2.0
import pytest

from boxmunge.printable_text import one_line, printable


def test_printable_keeps_newlines_only() -> None:
    assert printable("a\x1b[31mb\nc\td e") == "a[31mb\ncde"


def test_one_line_folds_whitespace_and_drops_controls() -> None:
    forged = "denied\nshop/web: applied 1a2b (verified)\r\n\x1b[2Kok x"
    assert one_line(forged, 200) == "denied shop/web: applied 1a2b (verified) [2Kok x"


def test_one_line_cuts_at_the_limit() -> None:
    assert one_line("x" * 10, 10) == "x" * 10
    assert one_line("x" * 11, 10) == "x" * 7 + "..."
    with pytest.raises(ValueError):
        one_line("x", 3)
