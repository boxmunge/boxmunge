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
MAX_DIAGNOSTICS = 20
MAX_EXCERPT = 160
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
GUIDE = "See docs/plugins/THEMES.md#6-dashboard-css-rules for allowed properties and syntax."


class CSSRefusal(ValueError):
    def __init__(self, message, at=None):
        super().__init__(message)
        self.at = at


def excerpt(subject, limit=MAX_EXCERPT):
    return subject if len(subject) <= limit else subject[:limit] + "…"


def diagnostic(css, at, subject, message):
    line = len(re.findall(r"\r\n|[\r\n\f]", css[:at])) + 1
    # A source excerpt must stay on the same output line as its remedy.
    subject = " ".join(excerpt(subject, 2 * MAX_EXCERPT + 32).split())
    return f"Line {line}{', ' + subject if subject else ''}: {message} {GUIDE}"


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
                raise CSSRefusal("Unclosed comment. Add */ to close it.", index)
            index = end + 2
            continue
        if char in "\"'":
            end = css.find(char, index + 1)
            if end < 0 or any(c in "\r\n\f" for c in css[index + 1 : end]):
                raise CSSRefusal("Unclosed string. Close the quote on the same line.", index)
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
                raise CSSRefusal("Unsupported character. Remove it or rewrite this rule using supported syntax.", index)
        token = tokens[-1]
        if token.kind in {"{", "(", "["}:
            stack.append(token.kind)
            if len(stack) > MAX_DEPTH:
                raise CSSRefusal("CSS nesting limit exceeded. Reduce nesting to at most 8 levels.", token.at)
        elif token.kind in {"}", ")", "]"}:
            if not stack or stack.pop() != {"}": "{", ")": "(", "]": "["}[token.kind]:
                raise CSSRefusal("Unbalanced delimiter. Match each opening bracket with its closing bracket.", token.at)
        if len(tokens) > MAX_TOKENS:
            raise CSSRefusal("CSS token count limit exceeded. Simplify the stylesheet to at most 32768 tokens.", token.at)
    if stack:
        raise CSSRefusal("Unclosed CSS block. Close each block, bracket and parenthesis.", tokens[-1].at)
    return tokens


class Checker:
    def __init__(self, tokens, css, assets):
        self.tokens, self.css, self.assets = tokens, css, set(assets)
        self.index, self.rules, self.reasons = 0, 0, []
        self.at, self.subject = 0, ""
        self.reported = set()

    def report(self, message):
        # Report the first repair for each declaration or rule, without follow-on errors.
        key = (self.at, self.subject)
        if key not in self.reported:
            if len(self.reasons) < MAX_DIAGNOSTICS:
                self.reasons.append(diagnostic(self.css, self.at, self.subject, message))
            self.reported.add(key)

    def diagnostics(self):
        extra = len(self.reported) - len(self.reasons)
        if extra:
            return self.reasons + [f"Line 1: and {extra} more diagnostics. Fix the listed declarations and check again. {GUIDE}"]
        return self.reasons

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
                    raise CSSRefusal("Unbalanced CSS value. Match each opening bracket with its closing bracket.")
                stack.pop()
            self.index += 1
        return self.tokens[start : self.index]

    def ruleset(self, nested=False, depth=0):
        if depth > MAX_DEPTH:
            raise CSSRefusal("CSS nesting limit exceeded. Reduce nesting to at most 8 levels.")
        while self.index < len(self.tokens):
            if self.tokens[self.index].kind == "}":
                if not nested:
                    raise CSSRefusal("Unexpected closing block. Remove the extra closing brace.")
                self.index += 1
                return
            self.rules += 1
            self.at, self.subject = self.tokens[self.index].at, ""
            if self.rules > MAX_RULES:
                raise CSSRefusal("CSS rule count limit exceeded. Reduce the stylesheet to at most 1024 rules.")
            prelude = self.until({"{", ";", "}"})
            if not prelude or self.index == len(self.tokens):
                raise CSSRefusal("Expected CSS rule block. Put declarations inside selector { property: value; }.")
            self.subject = excerpt(self.css[prelude[0].at : min(self.tokens[self.index].at, prelude[0].at + MAX_EXCERPT + 1)].strip())
            delimiter = self.tokens[self.index].kind
            self.index += 1
            if prelude[0].kind == "@":
                if len(prelude) < 2 or prelude[1].kind != "ident":
                    raise CSSRefusal("Invalid at-rule. Use a supported block-form at-rule.")
                name = prelude[1].value.lower()
                if name == "import":
                    raise CSSRefusal("@import is not allowed. Remove it and put supported rules directly in theme.css.")
                if name not in {"media", "supports", "container", "layer", "font-face"}:
                    raise CSSRefusal(f"Unsupported at-rule @{excerpt(name)}. Remove it or use @media, @supports, @container, @layer or @font-face blocks.")
                if delimiter != "{":
                    raise CSSRefusal(f"@{name} requires a block. Add braces around its rules.")
                if name == "font-face":
                    if len(prelude) != 2:
                        raise CSSRefusal("Invalid @font-face prelude. Put font descriptors inside @font-face { ... }.")
                    self.declarations(face=True)
                else:
                    if name != "layer" and len(prelude) == 2:
                        raise CSSRefusal(f"@{name} requires a condition. Add a condition before its block.")
                    self.values(prelude[2:], "at-rule")
                    self.ruleset(True, depth + 1)
            else:
                if delimiter != "{":
                    raise CSSRefusal("Expected selector block. Put declarations inside selector { property: value; }.")
                self.selector(prelude)
                self.declarations()
        if nested:
            raise CSSRefusal("Unclosed rule list. Add the closing brace.")

    def selector(self, tokens):
        try:
            Selectors(tokens, self.css).parse()
        except ValueError as exc:
            raise CSSRefusal("Unsupported or invalid selector syntax. Rewrite the selector using the supported classes, attributes and pseudo-classes.") from exc

    def declarations(self, face=False):
        seen = set()
        rule_at, selector = self.at, self.subject
        while self.index < len(self.tokens):
            if self.tokens[self.index].kind == "}":
                self.index += 1
                if face and not {"font-family", "src"} <= seen:
                    self.at, self.subject = rule_at, selector
                    self.report("Missing font-family or src. Add both descriptors to @font-face.")
                return
            if self.tokens[self.index].kind == ";":
                self.index += 1
                continue
            self.at = self.tokens[self.index].at
            self.subject = f"selector {selector}"
            if self.tokens[self.index].kind == "ident":
                self.subject += f", property {excerpt(self.tokens[self.index].value.lower())}"
            declaration = self.until({";", "}", "{"})
            if self.index < len(self.tokens) and self.tokens[self.index].kind == "{":
                raise CSSRefusal("Nested declarations are unsupported. Move this rule outside the enclosing selector block.")
            if (
                len(declaration) < 3
                or declaration[0].kind != "ident"
                or declaration[1].kind != ":"
            ):
                raise CSSRefusal("Expected property: value. Write one property name followed by a colon and a value.")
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
                raise CSSRefusal("Empty declaration value. Add a supported value or remove this declaration.")
            if any(t.kind == "!" for t in value):
                raise CSSRefusal("Invalid declaration priority. Remove the ! suffix or use !important.")
            if name not in (FACE if face else SAFE):
                self.report(
                    "This property may change protected content. Remove this declaration; use theme tokens for appearance and layout files for positioning."
                    if name in PROTECTED
                    else "Unsupported property. Remove this declaration or use an allowed property."
                )
            if name == "content" and (
                len(value) != 1 or value[0].kind != "string" or value[0].value != ""
            ):
                self.report('Only an empty string is allowed. Set content: "" or remove this declaration.')
            if face:
                raw = self.css[value[0].at : value[-1].at + len(value[-1].value)]
                if name == "font-style" and raw not in {"normal", "italic"}:
                    self.report("Invalid font-style. Use normal or italic.")
                if name == "font-weight" and not re.fullmatch(
                    r"[1-9]00(?: [1-9]00)?", raw
                ):
                    self.report("Invalid font-weight. Use a multiple of 100 from 100 to 900, or a two-value range.")
            if (
                face
                and name == "font-family"
                and not (len(value) == 1 and value[0].kind in {"string", "ident"})
            ):
                self.report("Invalid font-family descriptor. Use one plain or quoted font family name.")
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
                    self.report('Invalid font source. Use url("fonts/<name>.woff2") with one packaged WOFF2 file and optional format("woff2").')
            self.values(value, name)
            if self.index == len(self.tokens):
                raise CSSRefusal("Unclosed declarations. Add the closing brace.")
            if self.tokens[self.index].kind == ";":
                self.index += 1
        raise CSSRefusal("Unclosed declarations. Add the closing brace.")

    def values(self, tokens, property_name):
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token.kind in {"@", "{", "}", ";"}:
                self.report("Unsupported value syntax. Replace this value with supported CSS syntax.")
            if token.kind == "string" and property_name not in {
                "font-family",
                "content",
                "src",
            }:
                self.report("Unsupported string. Use an unquoted value or a direct known --bm- token reference.")
            if (
                token.kind == "ident"
                and index + 1 < len(tokens)
                and tokens[index + 1].kind == "("
            ):
                name = token.value.lower()
                if token.at + len(token.value) != tokens[index + 1].at:
                    self.report(
                        "Whitespace or comments separate the function name and parenthesis. Remove that gap."
                    )
                if name not in FUNCTIONS:
                    self.report(f"Unsupported function {excerpt(name)}(). Replace it with a supported function or direct known --bm- token reference.")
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
                    raise CSSRefusal("Unclosed value function. Add its closing parenthesis.")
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
                        self.report('Only WOFF2 font format is supported. Use format("woff2") in a font-face src descriptor.')
                    index = end + 1
                    continue
                if name == "var" and not (
                    len(body) == 1
                    and body[0].kind == "ident"
                    and body[0].value.startswith("--bm-")
                    and body[0].value.removeprefix("--bm-")
                    in (set(LIMITS["tokens"]) | set(SOURCE["derived"]))
                ):
                    self.report(
                        "Only direct known --bm- token references are supported. Use var(--bm-text), another listed token or derived spacing name without a fallback."
                    )
                self.values(body, property_name)
                index = end + 1
                continue
            if token.kind == "(":
                # Grouping is accepted in conditions, never as a disguised function value.
                if property_name != "at-rule":
                    self.report("Unsupported anonymous value function. Use a supported named function or a direct known --bm- token reference.")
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
            self.report(
                "URL does not name a packaged asset. Add the file under tex/ or fonts/ and use its relative package path in url()."
            )


def check_css(css, assets=()):
    if not isinstance(css, str):
        return [diagnostic("", 0, "", "CSS must be UTF-8 text. Save theme.css as UTF-8.")]
    try:
        size = len(css.encode("utf-8"))
    except UnicodeEncodeError:
        return [diagnostic(css, 0, "", "CSS must be UTF-8 text. Save theme.css as UTF-8.")]
    if size > MAX_BYTES:
        return [diagnostic(css, 0, "", "CSS byte size limit exceeded. Reduce theme.css to at most 128 KiB.")]
    if "\\" in css:
        return [diagnostic(css, css.index("\\"), "", "CSS escapes are unsupported. Write names and values without backslash escapes.")]
    for at, char in enumerate(css):
        if (ord(char) < 32 and char not in "\t\r\n\f") or char == "\x7f":
            return [diagnostic(css, at, "", "CSS control characters are not allowed. Remove this control character.")]
    checker = None
    try:
        checker = Checker(tokenize(css), css, assets)
        checker.ruleset()
        return checker.diagnostics()
    except (CSSRefusal, RecursionError) as exc:
        message = (
            str(exc) if isinstance(exc, CSSRefusal) else
            "CSS nesting limit exceeded. Simplify nested rules, selectors and functions."
        )
        if checker:
            checker.report(message)
            return checker.diagnostics()
        at = (exc.at or 0) if isinstance(exc, CSSRefusal) else 0
        return [diagnostic(css, at, "", message)]
