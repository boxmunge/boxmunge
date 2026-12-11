# SPDX-License-Identifier: Apache-2.0
"""Contrast over glass, including the range of the actual gradient colours.

These are token-pair checks, not a claim that every dashboard composition has
been measured. Browser screenshots complement the conservative backdrop bounds.
"""
import json
from pathlib import Path

import pytest

from boxmunge.theme_contrast import colour, over, contrast, surfaces, PAIRS

TOKENS = json.loads(Path('src/boxmunge/theme_tokens.json').read_text())['themes']


@pytest.mark.parametrize('theme', TOKENS)
@pytest.mark.parametrize('mode', ['dark', 'light'])
def test_gate_approval_risk_and_focus_contrast_over_glass_and_gradient(theme, mode):
    tokens = TOKENS[theme][mode]
    pairs = PAIRS
    # .bm-risk uses a10% danger tint. The text passkey badge uses13%;
    # the18% passkey button marker is an icon, with the component3:1 floor.
    for name, tint, required in pairs:
        foreground = colour(tokens[name])
        measured = min(contrast(foreground, over((*foreground[:3], tint), surface))
                       for surface in surfaces(tokens))
        assert measured >= required, (theme, mode, name, tint, measured, required)
    assert contrast(colour(tokens['on-accent']), colour(tokens['accent'])) >= 4.5
