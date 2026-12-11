# SPDX-License-Identifier: Apache-2.0
"""Bounded CSS tokenization and a deliberately conservative rule subset.

Selectors can acquire classes and protected attributes at runtime. Unless a
selector proves otherwise, every declaration is checked as reaching protected
content. Unknown syntax, escaped code points and unknown properties fail closed.
"""

import re
from dataclasses import dataclass

from boxmunge.theme_css_selectors import Selectors
from boxmunge.theme_values import LIMITS, SOURCE

MAX_BYTES = 128 * 1024
MAX_DEPTH = 8
MAX_RULES = 1024
MAX_TOKENS = 32768
IDENT = re.compile(r"-?(?:[a-zA-Z_]|--)[a-zA-Z0-9_-]*")
NUMBER = re.compile(r"[+-]?(?:\d+\.\d+|\d+|\.\d+)(?:%|[a-zA-Z]+)?")
PROTECTED = {
    "display",
    "visibility",
    "opacity",
    "clip-path",
    "mask",
    "transform",
    "position",
    "z-index",
    "font-size",
}
SAFE = {
    "color",
    "background-color",
    "background-image",
    "background",
    "border",
    "border-color",
    "border-top-color",
    "border-right-color",
    "border-bottom-color",
    "border-left-color",
    "border-style",
    "border-width",
    "border-radius",
    "outline-color",
    "outline-style",
    "outline-width",
    "text-decoration-color",
    "text-decoration-line",
    "text-decoration-style",
    "font-family",
    "content",
    "box-shadow",
    "text-shadow",
    "fill",
    "stroke",
    "caret-color",
    "accent-color",
}
FUNCTIONS = {
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "var",
    "linear-gradient",
    "radial-gradient",
    "repeating-linear-gradient",
    "repeating-radial-gradient",
    "url",
    "format",
}
FACE = {"font-family", "src", "font-style", "font-weight", "font-display"}


class CSSRefusal(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    at: int


def tokenize(css):
    tokens, index, stack = [], 0, []
    while index < len(css):
        char = css[index]
        if char in " \t\r\n\f":
            index += 1
            continue
        if css.startswith("/*", index):
            end = css.find("*/", index + 2)
            if end < 0:
                raise CSSRefusal(f"byte {index}: unclosed comment")
            index = end + 2
            continue
        if char in "\"'":
            end = css.find(char, index + 1)
            if end < 0 or any(c in "\r\n\f" for c in css[index + 1 : end]):
                raise CSSRefusal(f"byte {index}: unclosed string")
            tokens.append(Token("string", css[index + 1 : end], index))
            index = end + 1
        else:
            match = NUMBER.match(css, index) or IDENT.match(css, index)
            if match:
                kind = "number" if NUMBER.fullmatch(match[0]) else "ident"
                tokens.append(Token(kind, match[0], index))
                index = match.end()
            elif char in "{}()[]:;,@.#*+>~=|^$!/%-":
                tokens.append(Token(char, char, index))
                index += 1
            else:
                raise CSSRefusal(f"byte {index}: unsupported character {char!r}")
        token = tokens[-1]
        if token.kind in {"{", "(", "["}:
            stack.append(token.kind)
            if len(stack) > MAX_DEPTH:
                raise CSSRefusal("CSS nesting limit exceeded")
        elif token.kind in {"}", ")", "]"}:
            if not stack or stack.pop() != {"}": "{", ")": "(", "]": "["}[token.kind]:
                raise CSSRefusal(f"byte {token.at}: unbalanced delimiter")
        if len(tokens) > MAX_TOKENS:
            raise CSSRefusal("CSS token count limit exceeded")
    if stack:
        raise CSSRefusal("unclosed CSS block")
    return tokens


class Checker:
    def __init__(self, tokens, css, assets):
        self.tokens, self.css, self.assets = tokens, css, set(assets)
        self.index, self.rules, self.reasons = 0, 0, []

    def until(self, stops):
        start, stack = self.index, []
        while self.index < len(self.tokens):
            token = self.tokens[self.index]
            if not stack and token.kind in stops:
                break
            if token.kind in {"(", "["}:
                stack.append(token.kind)
            elif token.kind in {")", "]"}:
                if not stack:
                    raise CSSRefusal("unbalanced CSS value")
                stack.pop()
            self.index += 1
        return self.tokens[start : self.index]

    def ruleset(self, nested=False, depth=0):
        if depth > MAX_DEPTH:
            raise CSSRefusal("CSS nesting limit exceeded")
        while self.index < len(self.tokens):
            if self.tokens[self.index].kind == "}":
                if not nested:
                    raise CSSRefusal("unexpected closing block")
                self.index += 1
                return
            self.rules += 1
            if self.rules > MAX_RULES:
                raise CSSRefusal("CSS rule count limit exceeded")
            prelude = self.until({"{", ";", "}"})
            if not prelude or self.index == len(self.tokens):
                raise CSSRefusal("expected CSS rule block")
            delimiter = self.tokens[self.index].kind
            self.index += 1
            if prelude[0].kind == "@":
                if len(prelude) < 2 or prelude[1].kind != "ident":
                    raise CSSRefusal("invalid at-rule")
                name = prelude[1].value.lower()
                if name == "import":
                    self.reasons.append("@import is forbidden")
                if name not in {"media", "supports", "container", "layer", "font-face"}:
                    raise CSSRefusal(f"unsupported at-rule @{name}")
                if delimiter != "{":
                    raise CSSRefusal(f"@{name} requires a block")
                if name == "font-face":
                    if len(prelude) != 2:
                        raise CSSRefusal("invalid @font-face prelude")
                    self.declarations(face=True)
                else:
                    if name != "layer" and len(prelude) == 2:
                        raise CSSRefusal(f"@{name} requires a condition")
                    self.values(prelude[2:], "at-rule")
                    self.ruleset(True, depth + 1)
            else:
                if delimiter != "{":
                    raise CSSRefusal("expected selector block")
                self.selector(prelude)
                self.declarations()
        if nested:
            raise CSSRefusal("unclosed rule list")

    def selector(self, tokens):
        try:
            Selectors(tokens, self.css).parse()
        except ValueError as exc:
            raise CSSRefusal(str(exc)) from exc

    def declarations(self, face=False):
        seen = set()
        while self.index < len(self.tokens):
            if self.tokens[self.index].kind == "}":
                self.index += 1
                if face and not {"font-family", "src"} <= seen:
                    self.reasons.append("@font-face requires font-family and src")
                return
            if self.tokens[self.index].kind == ";":
                self.index += 1
                continue
            declaration = self.until({";", "}", "{"})
            if self.index < len(self.tokens) and self.tokens[self.index].kind == "{":
                raise CSSRefusal("nested declarations are unsupported")
            if (
                len(declaration) < 3
                or declaration[0].kind != "ident"
                or declaration[1].kind != ":"
            ):
                raise CSSRefusal("expected property: value")
            name = declaration[0].value.lower()
            value = declaration[2:]
            seen.add(name)
            if (
                len(value) >= 2
                and value[-2].kind == "!"
                and value[-1].value.lower() == "important"
            ):
                value = value[:-2]
            if not value:
                raise CSSRefusal("empty declaration value")
            if any(t.kind == "!" for t in value):
                raise CSSRefusal("invalid declaration priority")
            if name not in (FACE if face else SAFE):
                self.reasons.append(
                    f"{name}: forbidden on selectors that may match protected elements"
                    if name in PROTECTED
                    else f"{name}: unsupported property"
                )
            if name == "content" and (
                len(value) != 1 or value[0].kind != "string" or value[0].value != ""
            ):
                self.reasons.append("content must be an empty string")
            if face:
                raw = self.css[value[0].at : value[-1].at + len(value[-1].value)]
                if name == "font-style" and raw not in {"normal", "italic"}:
                    self.reasons.append("invalid font-style")
                if name == "font-weight" and not re.fullmatch(
                    r"[1-9]00(?: [1-9]00)?", raw
                ):
                    self.reasons.append("invalid font-weight")
            if (
                face
                and name == "font-family"
                and not (len(value) == 1 and value[0].kind in {"string", "ident"})
            ):
                self.reasons.append("invalid font-family descriptor")
            if face and name == "src":
                raw_value = (
                    self.css[value[0].at : self.tokens[self.index].at]
                    .strip()
                    .removesuffix("!important")
                    .strip()
                )
                if not re.fullmatch(
                    r"url\(\s*[\"\']?fonts/[A-Za-z0-9][A-Za-z0-9._-]*\.woff2[\"\']?\s*\)(?:\s+format\(\s*[\"\']woff2[\"\']\s*\))?",
                    raw_value,
                ):
                    self.reasons.append("src must name one packaged fonts/ WOFF2 file")
            self.values(value, name)
            if self.index == len(self.tokens):
                raise CSSRefusal("unclosed declarations")
            if self.tokens[self.index].kind == ";":
                self.index += 1
        raise CSSRefusal("unclosed declarations")

    def values(self, tokens, property_name):
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token.kind in {"@", "{", "}", ";"}:
                self.reasons.append(f"{property_name}: forbidden value syntax")
            if token.kind == "string" and property_name not in {
                "font-family",
                "content",
                "src",
            }:
                self.reasons.append(f"{property_name}: unsupported string")
            if (
                token.kind == "ident"
                and index + 1 < len(tokens)
                and tokens[index + 1].kind == "("
            ):
                name = token.value.lower()
                if token.at + len(token.value) != tokens[index + 1].at:
                    self.reasons.append(
                        "whitespace or comments between function name and parenthesis"
                    )
                if name not in FUNCTIONS:
                    self.reasons.append(f"unsupported function {name}()")
                end = index + 2
                depth = 1
                while end < len(tokens):
                    if tokens[end].kind == "(":
                        depth += 1
                    elif tokens[end].kind == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    end += 1
                if depth:
                    raise CSSRefusal("unclosed value function")
                body = tokens[index + 2 : end]
                if name == "url":
                    self.url(body)
                    index = end + 1
                    continue
                if name == "format":
                    if (
                        property_name != "src"
                        or len(body) != 1
                        or body[0].value != "woff2"
                    ):
                        self.reasons.append("only woff2 format is supported")
                    index = end + 1
                    continue
                if name == "var" and not (
                    len(body) == 1
                    and body[0].kind == "ident"
                    and body[0].value.startswith("--bm-")
                    and body[0].value.removeprefix("--bm-")
                    in (set(LIMITS["tokens"]) | set(SOURCE["derived"]))
                ):
                    self.reasons.append(
                        "only direct --bm- token references are supported"
                    )
                self.values(body, property_name)
                index = end + 1
                continue
            if token.kind == "(":
                # Grouping is accepted in conditions, never as a disguised function value.
                if property_name != "at-rule":
                    self.reasons.append("unsupported anonymous value function")
            index += 1

    def url(self, tokens):
        if len(tokens) == 1 and tokens[0].kind == "string":
            path = tokens[0].value
        elif tokens:
            begin = tokens[0].at
            end = tokens[-1].at + len(tokens[-1].value)
            path = self.css[begin:end]
        else:
            path = ""
        if (
            not re.fullmatch(r"(?:tex|fonts)/[A-Za-z0-9][A-Za-z0-9._-]*", path)
            or path not in self.assets
        ):
            self.reasons.append(
                f"url(): asset {path!r} is not a package tex/ or fonts/ file"
            )


def check_css(css, assets=()):
    if not isinstance(css, str):
        return ["CSS must be UTF-8 text"]
    try:
        size = len(css.encode("utf-8"))
    except UnicodeEncodeError:
        return ["CSS must be UTF-8 text"]
    if size > MAX_BYTES:
        return ["CSS byte size limit exceeded"]
    if "\\" in css:
        return ["CSS escapes are unsupported"]
    if any(ord(c) < 32 and c not in "\t\r\n\f" for c in css) or "\x7f" in css:
        return ["CSS control characters are forbidden"]
    checker = None
    try:
        checker = Checker(tokenize(css), css, assets)
        checker.ruleset()
        return checker.reasons
    except (CSSRefusal, RecursionError) as exc:
        return (checker.reasons if checker else []) + [str(exc)]
