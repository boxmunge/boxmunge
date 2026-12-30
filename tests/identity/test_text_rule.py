# SPDX-License-Identifier: Apache-2.0
"""The contract 2.3 text rule, with its vectors, at each place boxmunge applies it."""
from __future__ import annotations

import io
from pathlib import Path

import pytest
import yaml

import boxmunge.identity
from boxmunge.identity.brand_manifest import parse_brand
from boxmunge.identity.helper_args import HelperError, read_name_hint
from boxmunge.identity.text_rule import text_problem

CONTRACT_DIR = Path(boxmunge.identity.__file__).parent / "contract_v2"

REFUSED = [0x061C, 0x200B, 0x200E, 0x200F, *range(0x2028, 0x202F), *range(0x2060, 0x2065), *range(0x2066, 0x206A), 0xFEFF,
           0xFFF9, 0xFFFA, 0xFFFB]
ALLOWED = ["\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\U0001F468\u200d\U0001F469",
           "\u05e9\u05dc\u05d5\u05dd", "Zo\u00eb", " a ", "\u2764\ufe0f", "a\u3164b", "a\u2065b", "a\u206ab", "a\U000E0041b"]
NOTHING_VISIBLE = ["   ", "\u200c", "\u200c\u200d", " \u200d ", "\u3000", "\u3164", "\u115f\u1160", "\uffa0",
                   "\u2800\u2800", "\u00ad", "\u034f", "\ufe0f", "\u180e", "\u2065", "\u206f", "\U000E0020", " \u3164 "]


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
    assert "not its \\u escape" in errs[0]


def test_the_vendored_contract_still_words_the_rule_this_way() -> None:
    """A new contract that rewords the rule fails here, so text_rule.py gets read again."""
    text = (CONTRACT_DIR / "CONTRACT.md").read_text(encoding="utf-8")
    [rule] = [line for line in text.splitlines() if line.startswith("- The text rule (§6.5) applies to:")]
    for words in (
        "(U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069), U+200B, U+2060 to U+2064, U+FEFF, "
        "U+2028, U+2029 and U+FFF9 to U+FFFB, in addition to control characters.",
        "one that is not whitespace, not a Unicode Default_Ignorable_Code_Point, and not U+2800, U+3164, "
        "U+115F, U+1160 or U+FFA0.",
    ):
        assert words in rule
