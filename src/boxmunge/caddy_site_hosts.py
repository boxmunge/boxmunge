# SPDX-License-Identifier: Apache-2.0
"""The site addresses a set of Caddyfile site files declares, read the way
Caddy reads them, for caddy_site_guard.

Caddy sorts a site whose address carries a path (`auth.example.com/*`)
ahead of the bare `auth.example.com` site, whatever file each is in. So a
file in deploy's caddy/sites naming a host the platform reserves would be
answered instead of the UI's own site; the guard refuses any such address, and
this module finds the addresses:

- the files are lexed as Caddy lexes them (quotes, backquotes, comments,
  heredocs, line continuations) and concatenated in Caddy's import order;
- every `import` is spliced in, at any depth, as Caddy splices it: a
  snippet defined earlier (with its {args[N]} filled in) or files, which
  `load` reads; `load` refuses a file outside the directories it trusts;
- each server block's keys are its addresses: several per block, comma
  or space separated, on one line or continued by a trailing comma, the
  last block's braces optional.

Anything it cannot be sure of is refused (Unverifiable), never skipped: a
Caddy environment placeholder (`{$VAR}`, substituted before lexing), an
address holding a placeholder, unbalanced braces, imports nested too deep.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, replace

MAX_IMPORT_DEPTH = 10
_ARG = re.compile(r"\{args(?:\[(\d+)\]|\.(\d+))\}")
_ARG_SPREAD = re.compile(r"\{args\[(\d*):(\d*)\]\}")
_HEREDOC = re.compile(r"<<([A-Za-z0-9_-]+)\n")


class Unverifiable(ValueError):
    """Site files this module cannot read as Caddy would."""


@dataclass(frozen=True)
class Token:
    text: str
    origin: str      # the file it came from (for messages)
    line: int        # its line there; tokens of one line share (origin, line)
    quoted: bool = False

    def brace(self, which: str) -> bool:
        return not self.quoted and self.text == which


def lex(text: str, origin: str) -> list[Token]:
    if "{$" in text:
        raise Unverifiable(f"{origin} uses a Caddy environment placeholder ({{$...}}), whose "
                           "value cannot be checked; site files may not use one")
    tokens, i, n, line = [], 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line, i = line + 1, i + 1
        elif c in " \t\r":
            i += 1
        elif c == "\\" and text.startswith("\n", i + 1):
            line, i = line + 1, i + 2          # a continued line: still the same logical line
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "\"`":
            start, i, chars = line, i + 1, []
            while i < n and text[i] != c:
                if c == '"' and text[i] == "\\" and i + 1 < n and text[i + 1] in '"\\':
                    i += 1
                line += text[i] == "\n"
                chars.append(text[i])
                i += 1
            if i >= n:
                raise Unverifiable(f"{origin}:{start}: an unclosed quote")
            tokens.append(Token("".join(chars), origin, start, quoted=True))
            i += 1
        elif (heredoc := _HEREDOC.match(text, i)) is not None:
            marker, start = heredoc.group(1), line
            end = re.compile(rf"^[ \t]*{re.escape(marker)}(?=[ \t\r]|$)", re.M).search(text, heredoc.end())
            if end is None:
                raise Unverifiable(f"{origin}:{start}: a heredoc without its closing {marker}")
            body = text[heredoc.end():end.start()]
            line += body.count("\n") + 1
            tokens.append(Token(body, origin, start, quoted=True))
            i = end.end()
        else:
            chars = []
            while i < n and text[i] not in " \t\r\n":
                if text[i] == "\\" and i + 1 < n and text[i + 1] != "\n":
                    i += 1
                chars.append(text[i])
                i += 1
            tokens.append(Token("".join(chars), origin, line))
    return tokens


def _line_rest(tokens: list[Token], i: int) -> int:
    """The index just past the tokens on tokens[i]'s line."""
    j = i + 1
    while j < len(tokens) and (tokens[j].origin, tokens[j].line) == (tokens[i].origin, tokens[i].line):
        j += 1
    return j


def _first_on_line(tokens: list[Token], i: int) -> bool:
    return i == 0 or (tokens[i - 1].origin, tokens[i - 1].line) != (tokens[i].origin, tokens[i].line)


def _block_end(tokens: list[Token], i: int) -> int:
    """tokens[i] is an opening brace: the index just past its closing one."""
    depth = 0
    for j in range(i, len(tokens)):
        depth += tokens[j].brace("{") - tokens[j].brace("}")
        if depth == 0:
            return j + 1
    raise Unverifiable(f"{tokens[i].origin}:{tokens[i].line}: a block whose closing brace is missing")


def _substitute(body: list[Token], args: list[Token]) -> list[Token]:
    out = []
    for token in body:
        spread = _ARG_SPREAD.fullmatch(token.text)
        if spread:
            lo, hi = (int(x) if x else None for x in spread.groups())
            out += [replace(a, origin=token.origin, line=token.line) for a in args[lo:hi]]
            continue
        text = _ARG.sub(lambda m: args[int(m.group(1) or m.group(2))].text
                        if int(m.group(1) or m.group(2)) < len(args) else "", token.text)
        out.append(replace(token, text=text))
    return out


Load = Callable[[str, str], list[tuple[str, str]]]


def expand(tokens: list[Token], load: Load, snippets: dict[str, list[Token]] | None = None,
           depth: int = 0) -> list[Token]:
    """`tokens` with every import spliced in and snippet definitions taken
    out, as Caddy parses them. `load(pattern, importing_origin)` returns
    the (origin, text) of each file an import names, or raises Unverifiable."""
    if depth > MAX_IMPORT_DEPTH:
        raise Unverifiable(f"imports nest deeper than {MAX_IMPORT_DEPTH}")
    snippets = {} if snippets is None else snippets
    out, i, level = [], 0, 0
    while i < len(tokens):
        token = tokens[i]
        if token.text == "import" and not token.quoted and _first_on_line(tokens, i):
            end = _line_rest(tokens, i)
            args = tokens[i + 1:end]
            if not args:
                raise Unverifiable(f"{token.origin}:{token.line}: an import of nothing")
            if args[0].text in snippets:
                body = snippets[args[0].text]
            else:
                body = [t for origin, text in load(args[0].text, token.origin) for t in lex(text, origin)]
            out += expand(_substitute(body, args[1:]), load, snippets, depth + 1)
            i = end
        elif (level == 0 and not token.quoted and _first_on_line(tokens, i)
              and re.fullmatch(r"\(.+\)", token.text) and i + 1 < len(tokens) and tokens[i + 1].brace("{")):
            end = _block_end(tokens, i + 1)
            snippets[token.text[1:-1]] = tokens[i + 2:end - 1]
            i = end
        else:
            level += token.brace("{") - token.brace("}")
            out.append(token)
            i += 1
    return out


def addresses(tokens: list[Token]) -> list[Token]:
    """The site addresses of an expanded token stream: each server block's
    keys, split at commas."""
    found, i, n = [], 0, len(tokens)
    while i < n:
        if tokens[i].brace("{"):                       # a block without keys
            i = _block_end(tokens, i)
            continue
        if tokens[i].brace("}"):
            raise Unverifiable(f"{tokens[i].origin}:{tokens[i].line}: a closing brace with no block")
        keys = []
        while i < n and not tokens[i].brace("{"):
            keys.append(tokens[i])
            i += 1
            if (i < n and (tokens[i].origin, tokens[i].line) != (keys[-1].origin, keys[-1].line)
                    and not keys[-1].text.endswith(",")):
                break
        found += [replace(key, text=part) for key in keys for part in key.text.split(",") if part]
        if i < n and tokens[i].brace("{"):
            i = _block_end(tokens, i)
        else:
            break                                      # no braces: the rest is this block's
    return found


def host_of(address: str) -> str:
    """The host an address names: no scheme, port or path; lowercase, one
    trailing dot removed ("" for none, as `:443`)."""
    if "{" in address or "}" in address:
        raise Unverifiable(f"the site address {address!r} holds a placeholder, whose value cannot be checked")
    rest = address.strip().lower()
    rest = rest.split("://", 1)[1] if "://" in rest else rest
    rest = rest.split("/", 1)[0]
    if rest.startswith("["):
        host = rest[1:rest.find("]")] if "]" in rest else rest[1:]
    else:
        host = rest.rsplit(":", 1)[0] if ":" in rest else rest
    return host[:-1] if host.endswith(".") else host
