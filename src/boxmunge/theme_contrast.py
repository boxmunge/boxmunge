# SPDX-License-Identifier: Apache-2.0
"""WCAG AA gate pairs over composited glass and gradient bounds."""

import itertools
import re

from boxmunge.theme_values import parse_colour as colour, resolve_mode, split

PAIRS = [
    ("text", 0, 4.5),
    ("danger", 0.10, 4.5),
    ("risk-passkey", 0.13, 4.5),
    ("risk-passkey", 0.18, 3),
    ("focus", 0, 3),
]


def over(front, back):
    return (
        *[front[index] * front[3] + back[index] * (1 - front[3]) for index in range(3)],
        1,
    )


def saturate(value, amount):
    # CSS saturate's RGB matrix, applied to the backdrop before the glass.
    grey = sum(
        channel * weight for channel, weight in zip(value, (0.213, 0.715, 0.072))
    )
    return (
        *[min(1, max(0, grey + amount * (channel - grey))) for channel in value[:3]],
        1,
    )


def luminance(value):
    linear = [
        channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
        for channel in value[:3]
    ]
    return sum(
        channel * weight for channel, weight in zip(linear, (0.2126, 0.7152, 0.0722))
    )


def contrast(first, second):
    lower, upper = sorted((luminance(first), luminance(second)))
    return (upper + 0.05) / (lower + 0.05)


def surfaces(tokens):
    resolve = resolve_mode(tokens)
    tokens = {name: resolve(name) for name in tokens}
    amount = float(tokens["glass-sat"].removesuffix("%")) / 100
    backgrounds = [
        colour(tokens[key]) for key in ("bg", "bg-stop-1", "bg-stop-2", "bg-stop-3")
    ]
    # Each layer is a convex mixture of its premultiplied stops. Channel bounds
    # also cover combinations of positions in independent gradient layers.
    if tokens["bg-image"] != "none":
        for layer in reversed(split(tokens["bg-image"])):
            match = re.fullmatch(
                r"(?:repeating-)?(?:linear|radial)-gradient\((.*)\)", layer
            )
            if not match:
                raise ValueError("cannot measure gradient syntax")
            stops = []
            for part in split(match[1]):
                stop = re.match(
                    r"(transparent|#[0-9a-fA-F]+|rgba?\([^()]*\)|hsla?\([^()]*\))", part
                )
                if stop:
                    stops.append(
                        (0, 0, 0, 0) if stop[1] == "transparent" else colour(stop[1])
                    )
            if len(stops) < 2:
                raise ValueError("cannot measure gradient stops")
            samples = backgrounds + [
                over(stop, back) for stop in stops for back in backgrounds
            ]
            backgrounds = [
                (*[operation(c[index] for c in samples) for index in range(3)], 1)
                for operation in (min, max)
            ]
    # Saturation mixes channels with both positive and negative coefficients;
    # use every corner of the RGB bounds before taking the final bounds.
    corners = itertools.product(
        *[
            (min(c[i] for c in backgrounds), max(c[i] for c in backgrounds))
            for i in range(3)
        ]
    )
    backgrounds = [saturate((*corner, 1), amount) for corner in corners]
    backgrounds += [
        (*[operation(c[index] for c in backgrounds) for index in range(3)], 1)
        for operation in (min, max)
    ]
    return [
        over(colour(tokens["surface"]), background) for background in backgrounds
    ] + [colour(tokens["surface-solid"])]


def check_contrast(tokens):
    reasons = []
    for mode in ("dark", "light"):
        try:
            resolve = resolve_mode(tokens[mode])
            values = {name: resolve(name) for name in tokens[mode]}
            backgrounds = surfaces(values)
            for name, tint, required in PAIRS:
                foreground = colour(values[name])
                measured = min(
                    contrast(foreground, over((*foreground[:3], tint), surface))
                    for surface in backgrounds
                )
                if measured < required:
                    reasons.append(
                        f"{mode}/{name}: contrast {measured:.3f}:1 below {required}:1 (tint {tint:g})"
                    )
            measured = contrast(colour(values["on-accent"]), colour(values["accent"]))
            if measured < 4.5:
                reasons.append(
                    f"{mode}/on-accent: contrast {measured:.3f}:1 below 4.5:1 against accent"
                )
        except (KeyError, ValueError, TypeError, RecursionError) as exc:
            reasons.append(f"{mode}: cannot measure contrast: {exc}")
    return reasons
