# SPDX-License-Identifier: Apache-2.0
"""The contract 2.3 text rule, with its vectors, at each place boxmunge applies it."""
from __future__ import annotations

import io

import pytest
import yaml

from boxmunge.identity.brand_manifest import parse_brand
from boxmunge.identity.helper_args import HelperError, read_name_hint
from boxmunge.identity.text_rule import text_problem

REFUSED = [0x061C, 0x200B, 0x200E, 0x200F, *range(0x2028, 0x202F), *range(0x2060, 0x2065), *range(0x2066, 0x206A), 0xFEFF,
           0xFFF9, 0xFFFA, 0xFFFB]
ALLOWED = ["\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\U0001F468\u200d\U0001F469",
           "\u05e9\u05dc\u05d5\u05dd", "Zo\u00eb", " a "]
NOTHING_VISIBLE = ["   ", "\u200c", "\u200c\u200d", " \u200d ", "\u3000"]


def title(text: str):
    return parse_brand({"text": {"en": {"tab_title": text}}})


def alt(text: str):
    return parse_brand({"logo": {"path": "identity/logo.svg", "alt": text}})


@pytest.mark.parametrize("point", [0x07, 0x85, *REFUSED], ids=lambda p: f"U+{p:04X}")
def test_refused_everywhere_and_named(point: int) -> None:
    text = f"a{chr(point)}b"
    for parse in (title, alt):
        brand, errs = parse(text)
        assert brand is None and len(errs) == 1 and f"(U+{point:04X})" in errs[0]
    with pytest.raises(HelperError, match=rf"U\+{point:04X}"):
        read_name_hint(io.StringIO(text))


@pytest.mark.parametrize("text", ALLOWED)
def test_scripts_and_emoji_that_need_joiners_are_allowed(text: str) -> None:
    assert text_problem(text) is None
    assert title(text)[1] == [] and alt(text)[1] == []
    assert read_name_hint(io.StringIO(text + "\n")) == text


@pytest.mark.parametrize("text", NOTHING_VISIBLE, ids=ascii)
def test_text_with_nothing_visible_is_refused_everywhere(text: str) -> None:
    for parse in (title, alt):
        brand, errs = parse(text)
        assert brand is None and len(errs) == 1 and "has no visible character" in errs[0]
    with pytest.raises(HelperError, match="has no visible character"):
        read_name_hint(io.StringIO(text))


def test_the_name_hint_is_counted_after_nfc() -> None:
    decomposed, composed = "e\u0301", "\u00e9"
    assert read_name_hint(io.StringIO(decomposed * 64)) == composed * 64
    with pytest.raises(HelperError, match="1 to 64 characters"):
        read_name_hint(io.StringIO(decomposed * 65))


def test_a_lone_surrogate_from_a_yaml_escape_is_refused() -> None:
    brand, errs = parse_brand(yaml.safe_load(r'text: {en: {tab_title: "a\ud800b"}}'))
    assert brand is None and len(errs) == 1 and "(U+D800)" in errs[0]
