# SPDX-License-Identifier: Apache-2.0
"""Closed grammars and per-token envelopes for gate token values."""

import colorsys
import json
import math
import re
from pathlib import Path

DATA = Path(__file__).parent
SOURCE = json.loads((DATA / "theme_tokens.json").read_text())
LIMITS = json.loads((DATA / "theme_limits.json").read_text())
NUMBER = r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)"
REF = re.compile(r"var\(--bm-([a-z][a-z0-9-]*)\)")
FONT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9 -]{0,63}")
BUNDLED = {"Geist", "Geist Mono", "IBM Plex Mono"}
GENERICS = {"ui-sans-serif", "system-ui", "sans-serif", "ui-monospace", "monospace"}
ANIMATIONS = {
    "bm-ping",
    "bm-breathe",
    "bm-spin",
    "bm-shimmer",
    "bm-sweep",
    "bm-sweepbg",
    "bm-in",
    "bm-fade",
    "bm-pop",
    "bm-toastin",
    "bm-drawerin",
    "bm-feedin",
    "bm-rowin",
    "bm-flicker",
}
BLENDS = {
    "normal",
    "multiply",
    "screen",
    "overlay",
    "darken",
    "lighten",
    "color-dodge",
    "color-burn",
    "hard-light",
    "soft-light",
    "difference",
    "exclusion",
    "hue",
    "saturation",
    "color",
    "luminosity",
}


def split(value, delimiter=","):
    parts, start, depth, quote = [], 0, 0, ""
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
            if depth > 8:
                raise ValueError("value nesting limit exceeded")
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("unbalanced parentheses")
        elif char == delimiter and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    if depth or quote:
        raise ValueError("unclosed string or parentheses")
    parts.append(value[start:].strip())
    if any(not part for part in parts):
        raise ValueError("empty component")
    return parts


def parse_colour(value):
    if re.fullmatch(r"#[0-9a-fA-F]{3,4}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}", value):
        digits = value[1:]
        if len(digits) in (3, 4):
            digits = "".join(c * 2 for c in digits)
        channels = tuple(
            int(digits[i : i + 2], 16) / 255 for i in range(0, len(digits), 2)
        )
        return channels if len(channels) == 4 else (*channels, 1)
    match = re.fullmatch(r"(rgb|rgba|hsl|hsla)\(([^()]*)\)", value)
    if not match:
        raise ValueError("expected hex, numeric rgb() or hsl() colour")
    kind, body = match.groups()
    if "," in body:
        parts = split(body)
    else:
        parts = body.replace("/", " / ").split()
        if len(parts) == 4:
            raise ValueError("space-separated alpha requires /")
        if "/" in parts:
            if len(parts) != 5 or parts[3] != "/":
                raise ValueError("invalid colour alpha")
            parts.pop(3)
    if len(parts) not in (3, 4):
        raise ValueError("expected three colour channels and optional alpha")

    def component(text, maximum):
        if not re.fullmatch(NUMBER + r"%?", text):
            raise ValueError("non-numeric colour channel")
        result = float(text[:-1]) / 100 if text.endswith("%") else float(text) / maximum
        if not 0 <= result <= 1:
            raise ValueError("colour channel out of range")
        return result

    alpha = component(parts[3], 1) if len(parts) == 4 else 1
    if kind.startswith("rgb"):
        if "," in body and len({p.endswith("%") for p in parts[:3]}) != 1:
            raise ValueError("legacy RGB channels must use consistent units")
        return (*[component(p, 255) for p in parts[:3]], alpha)
    if not re.fullmatch(NUMBER + r"(?:deg)?", parts[0]) or any(
        not p.endswith("%") for p in parts[1:3]
    ):
        raise ValueError("expected numeric hue and percentage saturation/lightness")
    hue = float(parts[0].removesuffix("deg"))
    if not 0 <= hue <= 360:
        raise ValueError("hue out of range")
    return (
        *colorsys.hls_to_rgb(hue / 360, component(parts[2], 1), component(parts[1], 1)),
        alpha,
    )


def scalar(value, unit):
    if not re.fullmatch(NUMBER + re.escape(unit), value):
        raise ValueError(f"expected decimal {unit or 'number'}")
    return float(value[: -len(unit)] if unit else value)


def duration(value):
    match = re.fullmatch("(" + NUMBER + r")(ms|s)", value)
    if not match:
        raise ValueError("expected duration in ms or s")
    return float(match[1]) * (1000 if match[2] == "s" else 1)


def bounded(number, low, high):
    if not math.isfinite(number) or not low <= number <= high:
        raise ValueError(f"{number:g} outside [{low:g}, {high:g}]")


def easing(value):
    if value in {"linear", "ease", "ease-in", "ease-out", "ease-in-out"}:
        return
    match = re.fullmatch(r"cubic-bezier\((.*)\)", value)
    if match:
        numbers = [scalar(p.strip(), "") for p in split(match[1])]
        if len(numbers) != 4:
            raise ValueError("expected four bezier coordinates")
        for number, limits in zip(numbers, [(0, 1), (-1, 2), (0, 1), (-1, 2)]):
            bounded(number, *limits)
        return
    match = re.fullmatch(r"steps\(([1-9][0-9]?),\s*(start|end)\)", value)
    if not match:
        raise ValueError("invalid timing function")


def shadow(value, bound):
    if value == "none":
        return
    layers = split(value)
    if len(layers) > bound["max_layers"]:
        raise ValueError("shadow layer limit exceeded")
    for layer in layers:
        if layer.startswith("inset") and not bound["inset"]:
            raise ValueError("inset is not allowed in text shadow")
        match = re.fullmatch(
            r"(?:inset\s+)?(.*?)\s+(#[0-9a-fA-F]+|rgba?\([^()]*\)|hsla?\([^()]*\))",
            layer,
        )
        if not match:
            raise ValueError("invalid shadow")
        lengths = match[1].split()
        if len(lengths) == 4 and not bound["spread"]:
            raise ValueError("spread is not allowed in text shadow")
        if len(lengths) not in (2, 3, 4):
            raise ValueError("expected two to four shadow lengths")
        for i, text in enumerate(lengths):
            number = 0 if text == "0" else scalar(text, "px")
            bounded(number, 0 if i == 2 else -bound["px_max"], bound["px_max"])
        for number, limits in zip(parse_colour(match[2]), bound["channels"]):
            bounded(number, *limits)


def gradient(value, bound):
    if value == "none":
        return
    layers = split(value)
    if len(layers) > bound["max_layers"]:
        raise ValueError("gradient layer limit exceeded")
    for layer in layers:
        match = re.fullmatch(r"(repeating-)?(linear|radial)-gradient\((.*)\)", layer)
        if not match:
            raise ValueError("invalid gradient function")
        parts = split(match[3])
        prelude = parts[0]
        if prelude in {
            "to top",
            "to bottom",
            "to left",
            "to right",
            "to top left",
            "to top right",
            "to bottom left",
            "to bottom right",
        }:
            if match[2] != "linear":
                raise ValueError("invalid radial direction")
            parts.pop(0)
        elif re.fullmatch(NUMBER + "deg", prelude):
            bounded(scalar(prelude, "deg"), -360, 360)
            parts.pop(0)
        elif (
            " at " in prelude
            or prelude in {"circle", "ellipse"}
            or re.fullmatch(
                "(?:" + NUMBER + r"(?:px|%)\s+){1}" + NUMBER + r"(?:px|%)", prelude
            )
        ):
            if match[2] != "radial":
                raise ValueError("invalid linear prelude")
            chunks = prelude.split(" at ")
            if len(chunks) > 2:
                raise ValueError("invalid radial geometry")
            dimensions = chunks[0].split()
            if dimensions not in [["circle"], ["ellipse"]]:
                if len(dimensions) != 2:
                    raise ValueError("expected two radial dimensions")
                for word in dimensions:
                    gradient_position(word, bound)
                    if float(re.match(NUMBER, word)[0]) < 0:
                        raise ValueError("negative radial dimension")
            if len(chunks) == 2 and chunks[1] != "center":
                positions = chunks[1].split()
                if len(positions) != 2:
                    raise ValueError("expected two radial positions")
                for word in positions:
                    gradient_position(word, bound)
            parts.pop(0)
        if not 2 <= len(parts) <= bound["max_stops"]:
            raise ValueError("gradient stop limit exceeded")
        for part in parts:
            stop = re.fullmatch(
                r"(transparent|#[0-9a-fA-F]+|rgba?\([^()]*\)|hsla?\([^()]*\))(.*)", part
            )
            if not stop:
                raise ValueError("invalid gradient stop")
            if stop[1] != "transparent":
                for number, limits in zip(parse_colour(stop[1]), bound["channels"]):
                    bounded(number, *limits)
            positions = stop[2].split()
            if len(positions) > 2:
                raise ValueError("too many gradient stop positions")
            for position in positions:
                gradient_position(position, bound)


def gradient_position(value, bound):
    if value == "0":
        return
    unit = "%" if value.endswith("%") else "px"
    maximum = bound["percent_max"] if unit == "%" else bound["px_max"]
    bounded(scalar(value, unit), -maximum, maximum)


def check_value(value, bound, fonts):
    kind = bound["type"]
    if kind == "colour":
        for number, limits in zip(parse_colour(value), bound["channels"]):
            bounded(number, *limits)
    elif kind in {"length", "number", "weight", "duration"}:
        number = (
            duration(value)
            if kind == "duration"
            else scalar(value, bound.get("unit", ""))
        )
        bounded(number, bound["min"], bound["max"])
        if kind == "weight" and (number % 100 or not 100 <= number <= 900):
            raise ValueError("weight must be a multiple of 100 in 100..900")
    elif kind == "font":
        parts = split(value)
        if len(parts) > bound["max_families"]:
            raise ValueError("font family count limit exceeded")
        families = []
        for part in parts:
            if part.lower() in {
                "inherit",
                "initial",
                "unset",
                "revert",
                "revert-layer",
                "default",
            }:
                raise ValueError("CSS-wide font keyword is forbidden")
            if part[0] in "\"'":
                if part[-1] != part[0]:
                    raise ValueError("unclosed font family")
                part = part[1:-1]
            families.append(part)
        if any(not FONT_NAME.fullmatch(p) for p in families):
            raise ValueError("invalid font family")
        if not set(families) & (BUNDLED | set(fonts)):
            raise ValueError("font stack needs a bundled or packaged font")
    elif kind == "shadow":
        shadow(value, bound)
    elif kind == "gradient":
        gradient(value, bound)
    elif kind == "easing":
        if not value.startswith("cubic-bezier("):
            raise ValueError("expected cubic-bezier")
        easing(value)
    elif kind == "animation":
        if value == "none":
            return
        match = re.fullmatch(
            r"([a-z-]+)\s+(\S+)\s+(.+?)\s+(infinite|[1-9][0-9]?)", value
        )
        if not match or match[1] not in ANIMATIONS:
            raise ValueError("unknown animation or invalid shorthand")
        bounded(duration(match[2]), bound["min_ms"], bound["max_ms"])
        easing(match[3])
    elif kind == "blend":
        if value not in BLENDS:
            raise ValueError("unknown blend mode")
    elif kind == "enum":
        if value not in bound["values"]:
            raise ValueError("unknown enum value")
    else:
        raise ValueError("unknown token type")


def compatible(first, second):
    return first["type"] == second["type"] and first.get("unit") == second.get("unit")


def resolve_mode(tokens):
    resolved, visiting = {}, set()

    def visit(name):
        if name in visiting:
            raise ValueError(f"reference cycle at {name}")
        if name in resolved:
            return resolved[name]
        if name not in LIMITS["tokens"] or name not in tokens:
            raise ValueError(f"unknown reference {name}")
        value = tokens[name]
        if not isinstance(value, str) or len(value) > 4096 or not value.isascii():
            raise ValueError("expected ASCII CSS string of at most 4096 characters")
        if re.search(r"[\\{};@<>\x00-\x1f\x7f]|/\*", value):
            raise ValueError("forbidden token syntax")
        visiting.add(name)

        def replace(match):
            target = match[1]
            if target not in LIMITS["tokens"]:
                raise ValueError(f"unknown reference {target}")
            full = match.span() == (0, len(value))
            if not (
                compatible(LIMITS["tokens"][name], LIMITS["tokens"][target])
                if full
                else LIMITS["tokens"][name]["type"] in {"shadow", "gradient"}
                and LIMITS["tokens"][target]["type"] == "colour"
            ):
                raise ValueError(f"incompatible reference {name} -> {target}")
            return visit(target)

        try:
            result = REF.sub(replace, value)
            if len(result) > 16384:
                raise ValueError("expanded token size limit exceeded")
            resolved[name] = result
            return result
        finally:
            visiting.remove(name)

    return visit


def validate_tokens(tokens, fonts=()):
    reasons = []
    if not isinstance(tokens, dict):
        return ["tokens: expected dark and light objects"]
    if set(tokens) != {"dark", "light"}:
        reasons.append("tokens: expected exactly dark and light modes")
    for mode in ("dark", "light"):
        values = tokens.get(mode)
        if not isinstance(values, dict):
            reasons.append(f"{mode}: expected token object")
            continue
        for name in sorted(set(LIMITS["tokens"]) - set(values)):
            reasons.append(f"{mode}/{name}: missing token")
        for name in sorted(set(values) - set(LIMITS["tokens"])):
            reasons.append(f"{mode}/{name}: unknown token")
        resolve = resolve_mode(values)
        for name, bound in LIMITS["tokens"].items():
            if name not in values:
                continue
            try:
                check_value(resolve(name), bound, fonts)
            except (ValueError, TypeError, RecursionError) as exc:
                reasons.append(f"{mode}/{name}: {exc}")
    return reasons
