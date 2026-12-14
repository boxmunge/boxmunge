# SPDX-License-Identifier: Apache-2.0
"""Contrast over glass, including the range of the actual gradient colours.

These are token-pair checks, not a claim that every dashboard composition has
been measured. Browser screenshots complement the conservative backdrop bounds.
"""
import json
from pathlib import Path

import pytest

TOKENS = json.loads(Path('src/boxmunge/theme_tokens.json').read_text())['themes']


def colour(value):
    value = value.removeprefix('#')
    channels = tuple(int(value[index:index + 2], 16) / 255 for index in range(0, len(value), 2))
    return channels if len(channels) == 4 else (*channels, 1)


def over(front, back):
    return (*[front[index] * front[3] + back[index] * (1 - front[3]) for index in range(3)], 1)


def saturate(value, amount):
    # CSS saturate's RGB matrix, applied to the backdrop before the glass.
    grey = sum(channel * weight for channel, weight in zip(value, (.213, .715, .072)))
    return (*[min(1, max(0, grey + amount * (channel - grey))) for channel in value[:3]], 1)


def luminance(value):
    linear = [channel / 12.92 if channel <= .04045 else ((channel + .055) / 1.055) ** 2.4
              for channel in value[:3]]
    return sum(channel * weight for channel, weight in zip(linear, (.2126, .7152, .0722)))


def contrast(first, second):
    lower, upper = sorted((luminance(first), luminance(second)))
    return (upper + .05) / (lower + .05)


def surfaces(tokens):
    amount = float(tokens['glass-sat'].removesuffix('%')) / 100
    backgrounds = [saturate(colour(tokens[key]), amount)
                   for key in ('bg', 'bg-stop-1', 'bg-stop-2', 'bg-stop-3')]
    # Include channelwise bounds as well as actual stops. Blur and the layered
    # gradient mix these colours; only testing the flat base would miss them.
    backgrounds += [(*[operation(c[index] for c in backgrounds) for index in range(3)], 1)
                    for operation in (min, max)]
    return [over(colour(tokens['surface']), background) for background in backgrounds] + [colour(tokens['surface-solid'])]


@pytest.mark.parametrize('theme', TOKENS)
@pytest.mark.parametrize('mode', ['dark', 'light'])
def test_gate_approval_risk_and_focus_contrast_over_glass_and_gradient(theme, mode):
    tokens = TOKENS[theme][mode]
    pairs = [('text', 0, 4.5), ('danger', .10, 4.5),
             ('risk-passkey', .13, 4.5), ('risk-passkey', .18, 3), ('focus', 0, 3)]
    # .bm-risk uses a10% danger tint. The text passkey badge uses13%;
    # the18% passkey button marker is an icon, with the component3:1 floor.
    for name, tint, required in pairs:
        foreground = colour(tokens[name])
        measured = min(contrast(foreground, over((*foreground[:3], tint), surface))
                       for surface in surfaces(tokens))
        assert measured >= required, (theme, mode, name, tint, measured, required)
    assert contrast(colour(tokens['on-accent']), colour(tokens['accent'])) >= 4.5
