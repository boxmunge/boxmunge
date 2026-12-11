# SPDX-License-Identifier: Apache-2.0
"""Parse the supported selector subset without guessing at unknown syntax."""

import re

SIMPLE = {
    "root",
    "hover",
    "focus",
    "focus-visible",
    "focus-within",
    "active",
    "disabled",
    "enabled",
    "checked",
    "indeterminate",
    "empty",
    "first-child",
    "last-child",
    "only-child",
    "first-of-type",
    "last-of-type",
    "only-of-type",
    "link",
    "visited",
    "target",
}
ELEMENTS = {
    "before",
    "after",
    "first-line",
    "first-letter",
    "selection",
    "placeholder",
    "marker",
}


class Selectors:
    def __init__(self, tokens, css):
        self.tokens, self.css, self.index = tokens, css, 0

    def error(self):
        raise ValueError("unsupported or invalid selector syntax")

    def kind(self):
        return self.tokens[self.index].kind if self.index < len(self.tokens) else None

    def space(self):
        if not self.index:
            return False
        before, after = self.tokens[self.index - 1 : self.index + 1]
        end = before.at + len(before.value) + (2 if before.kind == "string" else 0)
        gap = re.sub(r"/\*.*?\*/", "", self.css[end : after.at], flags=re.S)
        return any(c.isspace() for c in gap)

    def ident(self):
        if self.kind() != "ident":
            self.error()
        self.index += 1

    def parse(self):
        if not self.tokens:
            self.error()
        while self.index < len(self.tokens):
            self.compound()
            if self.kind() is None:
                return
            if self.kind() in {",", ">", "+", "~"}:
                self.index += 1
                if self.kind() is None:
                    self.error()
            elif not self.space():
                self.error()

    def compound(self):
        start = self.index
        if self.kind() in {"ident", "*"}:
            self.index += 1
        while self.kind() in {".", "#", "[", ":"}:
            if self.index > start and self.space():
                break
            kind = self.kind()
            self.index += 1
            if kind in {".", "#"}:
                if self.kind() is None or self.space():
                    self.error()
                self.ident()
            elif kind == "[":
                self.attribute()
            else:
                self.pseudo()
        if self.index == start:
            self.error()

    def attribute(self):
        self.ident()
        if self.kind() == "]":
            self.index += 1
            return
        if self.kind() in {"~", "|", "^", "$", "*"}:
            self.index += 1
        if self.kind() != "=":
            self.error()
        self.index += 1
        if self.kind() not in {"ident", "string", "number"}:
            self.error()
        self.index += 1
        if self.kind() == "ident" and self.tokens[self.index].value.lower() in {
            "i",
            "s",
        }:
            self.index += 1
        if self.kind() != "]":
            self.error()
        self.index += 1

    def pseudo(self):
        element = self.kind() == ":"
        if element:
            self.index += 1
        if self.kind() is None or self.space():
            self.error()
        self.ident()
        token = self.tokens[self.index - 1]
        name = token.value.lower()
        if self.kind() == "(":
            if element or name not in {"is", "where", "not"}:
                self.error()
            if token.at + len(token.value) != self.tokens[self.index].at:
                self.error()
            self.index += 1
            start = self.index
            depth = 1
            while self.index < len(self.tokens):
                if self.kind() == "(":
                    depth += 1
                elif self.kind() == ")":
                    depth -= 1
                    if depth == 0:
                        break
                self.index += 1
            if depth:
                self.error()
            Selectors(self.tokens[start : self.index], self.css).parse()
            self.index += 1
        elif name not in (ELEMENTS if element else SIMPLE):
            self.error()
