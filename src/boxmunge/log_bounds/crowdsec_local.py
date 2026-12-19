# SPDX-License-Identifier: Apache-2.0
"""boxmunge's flush block in /etc/crowdsec/config.yaml.local, edited as text.

Debian's crowdsec package writes config.yaml.local itself on every box
(`db_config:` / `  use_wal: true`), so the block goes INSIDE an existing
top-level `db_config:` mapping, between indented marker comments, as one more
key; without one it is appended as its own `db_config:`. Nothing else in the
file is touched, comments included, and removing it takes out only the
marked lines. The result is parsed again and must equal the operator's own
document plus exactly boxmunge's flush, or nothing is written.

The marked lines must be exactly what boxmunge writes (an edit inside them
is refused, never dropped). The END marker carries what to restore on
revert: " [created]" when boxmunge made the file (an empty file it made is
removed; one that was there stays, even empty), " [no final newline]" when
the file ended without one.

YAML is read strictly: PyYAML keeps the last of two equal keys silently,
while CrowdSec refuses the file, so a repeated key is refused here too. A
file that is empty or holds only comments is an empty mapping. An
operator's own db_config.flush, a db_config written in flow style
(`db_config: {...}`) and anything that is not a mapping are refused.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml

from boxmunge.log_bounds.base import BoundsError

BEGIN = "# >>> boxmunge retention (logging.max_age; managed by retention-apply, do not edit)"
END = "# <<< boxmunge retention"
CREATED = " [created]"
NO_FINAL_NEWLINE = " [no final newline]"
_DB_LINE = re.compile(r"db_config:[ \t]*(#.*)?")
_QUOTED_DB = re.compile(r"""\s*["']db_config["']\s*:.*""")
_FLOW_DB = re.compile(r"\s*db_config\s*:\s*[{\[].*")
_CHILD = re.compile(r"([ \t]+)\S")
_AGE = r"max_age: [1-9][0-9]*h"
_MERGE_TAG = "tag:yaml.org,2002:merge"


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice in one mapping."""


class _RepeatedKey(Exception):
    pass


def _mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict:
    seen: set = set()
    for key_node, _ in node.value:       # the mapping's own keys: merge keys (<<) are not
        if key_node.tag == _MERGE_TAG:   # repeats, and an explicit key may override one
            continue
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise _RepeatedKey(f"the key {key!r} is given twice (line "
                               f"{key_node.start_mark.line + 1}), which CrowdSec refuses")
        seen.add(key)
    loader.flatten_mapping(node)
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load(text: str, path) -> dict[str, Any]:
    """The document as a mapping ({} for an empty or comment-only file).
    Raises BoundsError for invalid YAML, a repeated key or a non-mapping."""
    _plain(text, path)
    try:
        doc = yaml.load(text, Loader=_StrictLoader) if text.strip() else None  # noqa: S506
    except _RepeatedKey as e:
        raise BoundsError(f"{path}: {e}; boxmunge will not edit it") from e
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML: {e}; boxmunge will not edit it") from e
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        raise BoundsError(f"{path} is not a YAML mapping; boxmunge will not edit it")
    return doc


def _plain(text: str, path) -> None:
    if "\r" in text:
        raise BoundsError(f"{path} has CR (Windows or old Mac) line endings; boxmunge will not "
                          f"edit it. Convert it to plain newlines")
    if text.startswith("\ufeff"):
        raise BoundsError(f"{path} starts with a byte-order mark; boxmunge will not edit it. "
                          f"Remove the mark")


_END_LINE = re.compile(re.escape(END) + rf"(?:{re.escape(CREATED)})?(?:{re.escape(NO_FINAL_NEWLINE)})?")


@dataclass(frozen=True)
class Split:
    rest: str                 # the file without boxmunge's lines
    ours: bool                # boxmunge's lines were there
    created: bool = False     # boxmunge made the file
    no_final_newline: bool = False


def split(text: str, path) -> Split:
    """The file without boxmunge's marked lines (at any indentation). Raises
    BoundsError for markers that are not one BEGIN line then one END line,
    or for lines between them that are not boxmunge's."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if line.strip() == BEGIN]
    ends = [i for i, line in enumerate(lines) if line.strip().startswith(END)]
    if not begins and not ends:
        return Split(text, ours=False)
    _plain(text, path)
    if any(not _END_LINE.fullmatch(lines[i].strip()) for i in ends):
        raise BoundsError(f"{path}: boxmunge's end marker line was changed (edited by hand?); "
                          f"nothing is changed or restarted. Put back the line from '{END}'; "
                          f"the daily log-retention run (04:30) then applies it")
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise BoundsError(f"{path} has boxmunge's retention markers out of order or "
                          f"repeated; remove the lines from '{BEGIN}' to '{END}'; "
                          f"the daily log-retention run (04:30) then applies it")
    b, e = begins[0], ends[0]
    pad = lines[b][:len(lines[b]) - len(lines[b].lstrip())]
    inner = [line.rstrip("\n") for line in lines[b + 1:e]]
    top = re.fullmatch(rf"db_config:\n  flush:\n    {_AGE}", "\n".join(inner))
    nested = re.fullmatch(rf"{re.escape(pad)}flush:\n{re.escape(pad)}  {_AGE}", "\n".join(inner))
    if not ((top and not pad) or (nested and pad)):
        raise BoundsError(f"{path}: the lines between boxmunge's retention markers are not as "
                          f"boxmunge wrote them (edited by hand?); nothing is changed or "
                          f"restarted. Move your settings out of the marked block; "
                          f"the daily log-retention run (04:30) then applies it")
    flags = lines[e].strip()[len(END):]
    rest = "".join(lines[:b] + lines[e + 1:])
    no_nl = NO_FINAL_NEWLINE in flags
    if no_nl and rest.endswith("\n"):
        rest = rest[:-1]
    return Split(rest, ours=True, created=CREATED in flags, no_final_newline=no_nl)


def operators_flush_age(doc: dict[str, Any]) -> str | None:
    """The operator's own db_config.flush.max_age, if any."""
    db = doc.get("db_config")
    flush = db.get("flush") if isinstance(db, dict) else None
    age = flush.get("max_age") if isinstance(flush, dict) else None
    return None if age is None else str(age)


def with_flush(rest: str, hours: int, path, *, created: bool) -> str:
    """The operator's text with boxmunge's flush max_age added. Raises
    BoundsError when that cannot be done without touching their settings."""
    doc = load(rest, path)
    db = doc.get("db_config")
    if isinstance(db, dict) and "flush" in db:
        raise BoundsError(f"{path} sets its own db_config.flush, which boxmunge did not write, "
                          f"without a max_age as strict as logging.max_age; it is left as it "
                          f"is and logging.max_age does not bound CrowdSec's database. Set its "
                          f"max_age yourself, or remove that flush setting to let boxmunge "
                          f"manage it")
    lines = rest.splitlines(keepends=True)
    end = END + (CREATED if created else "")
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
        end += NO_FINAL_NEWLINE
    if "db_config" not in doc:
        lines += [f"{BEGIN}\n", "db_config:\n", "  flush:\n", f"    max_age: {hours}h\n",
                  f"{end}\n"]
    else:
        at = [i for i, line in enumerate(lines) if _DB_LINE.fullmatch(line.rstrip("\n"))]
        if len(at) != 1 or not (db is None or isinstance(db, dict)):
            raise BoundsError(f"{path}: {_why_not_found(lines)}; add "
                              f"`flush: {{max_age: {hours}h}}` under db_config yourself")
        pad = _indent(lines, at[0])
        lines[at[0] + 1:at[0] + 1] = [f"{pad}{BEGIN}\n", f"{pad}flush:\n",
                                      f"{pad}  max_age: {hours}h\n", f"{pad}{end}\n"]
    out = "".join(lines)
    merged = load(out, path)
    expected = dict(doc)
    expected["db_config"] = {**(db or {}), "flush": {"max_age": f"{hours}h"}}
    if merged != expected:
        raise BoundsError(f"{path}: adding boxmunge's flush setting would change more than "
                          f"that key; left as it is")
    return out


def _why_not_found(lines: list[str]) -> str:
    text = [line.rstrip("\n") for line in lines]
    if any(_QUOTED_DB.fullmatch(line) for line in text):
        return "its db_config key is quoted, which boxmunge does not edit"
    if any(_FLOW_DB.fullmatch(line) for line in text):
        return "its db_config is written in flow style ({...}), which boxmunge does not edit"
    if sum(bool(_DB_LINE.fullmatch(line)) for line in text) > 1:
        return "it has more than one db_config line"
    return "its db_config is not a plain block mapping at the top level boxmunge can add to"


def _indent(lines: list[str], at: int) -> str:
    """The indentation of db_config's first child (two spaces when it has none)."""
    for line in lines[at + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _CHILD.match(line)
        return m[1] if m else "  "
    return "  "
