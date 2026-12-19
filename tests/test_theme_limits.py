# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import pytest
from tests.theme_helpers import SOURCE
from boxmunge.theme_values import validate_tokens


def test_complete_bounds_and_looping_periods():
    limits = json.loads(Path("src/boxmunge/theme_limits.json").read_text())
    assert set(limits["tokens"]) == set(SOURCE["themes"]["graphite"]["dark"])
    assert limits["looping_periods"] == ["pulse", "overlay-anim"]
    assert limits["margin_rule"]


@pytest.mark.parametrize("theme", SOURCE["themes"])
def test_all_builtin_bounds(theme):
    assert validate_tokens(SOURCE["themes"][theme]) == []


@pytest.mark.parametrize(
    "name,value",
    [
        ("size-1", "0px"),
        ("size-1", "999px"),
        ("density", "NaN"),
        ("noise", "2"),
        ("w-regular", "450"),
        ("label-case", "capitalize"),
        ("bg", "red"),
        ("bg", "url(x)"),
        ("bg", "#0000"),
        ("text", "var(--bm-size-1)"),
        ("text", "var(--bm-missing)"),
        ("font-sans", '"Unknown", sans-serif'),
        ("font-sans", '"Geist"; color:red'),
        ("dur-slow", "2001ms"),
        ("pulse", "11s"),
        ("ease-enter", "cubic-bezier(-1, 0, 1, 1)"),
        ("ease-enter", "cubic-bezier(0, 3, 1, 1)"),
        ("overlay-anim", "evil 6s linear infinite"),
        ("overlay-anim", "bm-flicker 11s linear infinite"),
        ("overlay", "linear-gradient(#fff,#000,#fff,#000,#fff,#000,#fff)"),
        ("elev-1", ",".join(["0 0 1px #fff"] * 5)),
        ("elev-1", "0 0 99999px #fff"),
        ("noise-blend", "evil"),
        ("size-1", "calc(1px + 2px)"),
        ("size-1", "1e9px"),
    ],
)
def test_invalid_typed_bounded_values(name, value):
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"][name] = value
    assert any("dark/" + name in reason for reason in validate_tokens(tokens))


def test_references_resolved_with_destination_bounds_and_cycles():
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"].update(text="var(--bm-text-2)", **{"text-2": "var(--bm-text)"})
    assert any("cycle" in reason for reason in validate_tokens(tokens))
    tokens["dark"].update(
        text="#ffffff", **{"text-2": "#ffffff", "size-1": "var(--bm-size-7)"}
    )
    assert any("size-1" in reason for reason in validate_tokens(tokens))


def test_colour_grammars_and_compatible_references():
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"].update(
        bg="rgb(11, 14, 18)", text="hsl(210, 32%, 93%)", focus="var(--bm-accent)"
    )
    assert validate_tokens(tokens) == []


@pytest.mark.parametrize(
    "value", ['"Geist', 'Geist"', '"Geist"junk', '"Geist",' + ",".join(["serif"] * 8)]
)
def test_font_stack_syntax_and_count(value):
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"]["font-sans"] = value
    assert any("font-sans" in r for r in validate_tokens(tokens))


@pytest.mark.parametrize(
    "name,value",
    [
        ("bg", "rgb(11 14 18 1)"),
        ("bg", "rgb(4%, 14, 7%)"),
        ("text", "hsl(210 32% 93% 1)"),
        ("overlay", "linear-gradient(to left left, #fff, #000)"),
        ("overlay", "radial-gradient(-1px 10px at 50% 50%, #fff, #000)"),
        ("font-sans", 'inherit, "Geist"'),
        ("font-sans", 'INHERIT, "Geist"'),
    ],
)
def test_invalid_css_token_grammars(name, value):
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"][name] = value
    assert any("dark/" + name in r for r in validate_tokens(tokens))


def test_numeric_envelope_policy_matches_builtin_samples():
    document = json.loads(Path("src/boxmunge/theme_limits.json").read_text())
    limits, held = document["tokens"], set(document["held"]["tokens"])
    assert held <= set(limits)
    for name, bound in limits.items():
        if bound["type"] not in {"length", "number", "duration", "weight"}:
            continue
        unit = bound.get("unit", "")

        def number(value):
            if bound["type"] == "duration":
                return (
                    float(value[:-2])
                    if value.endswith("ms")
                    else float(value[:-1]) * 1000
                )
            return float(value[: -len(unit)] if unit else value)

        samples = [
            number(t[mode][name])
            for t in SOURCE["themes"].values()
            for mode in ("dark", "light")
        ]
        assert bound["min"] <= min(samples) and bound["max"] >= max(samples), name
        if name in held:
            continue  # kept at the 0.13.4 envelope so existing custom themes stay valid
        margin = 0.25 * max(abs(min(samples)), abs(max(samples)), 0.01)
        assert bound["min"] >= min(samples) - margin - 1e-8
        assert bound["max"] <= max(samples) + margin + 1e-8


# The 0.13.4 envelope for the tokens 0.13.5 tightened, pinned literally so it can never narrow silently.
HELD_0134 = {
    "size-6": (14.0, 30.0), "size-7": (19.5, 42.5), "density": (0.55, 1.25), "ctl-h": (21.0, 45.0),
    "r-sm": (0, 7.5), "r-md": (0, 12.5), "r-lg": (0, 20.0), "dur-standard": (100.0, 300.0),
}


def test_held_bounds_keep_their_0134_values():
    document = json.loads(Path("src/boxmunge/theme_limits.json").read_text())
    assert set(document["held"]["tokens"]) == set(HELD_0134)
    for name, (low, high) in HELD_0134.items():
        bound = document["tokens"][name]
        assert (bound["min"], bound["max"]) == (low, high), name


@pytest.mark.parametrize(
    "name,value",
    [("size-1", "١١px"), ("bg", "rgb(11\u00a014\u00a018)"), ("density", "١")],
)
def test_non_css_numeric_characters_refused(name, value):
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"][name] = value
    assert any("dark/" + name in r for r in validate_tokens(tokens))


@pytest.mark.parametrize(
    "name,value",
    [
        ("overlay", "linear-gradient(#000, #000)"),
        ("elev-1", "0 0 1px #ff00ff"),
        ("text-glow", "inset 0 0 1px #7fdc9a59"),
        ("text-glow", "0 0 1px 0 #7fdc9a59"),
    ],
)
def test_compound_colour_envelopes_and_shadow_types(name, value):
    tokens = json.loads(json.dumps(SOURCE["themes"]["graphite"]))
    tokens["dark"][name] = value
    assert any("dark/" + name in r for r in validate_tokens(tokens))
