# SPDX-License-Identifier: Apache-2.0
"""boxmunge's flush block in /etc/crowdsec/config.yaml.local, edited as text.

Debian's crowdsec package writes config.yaml.local itself on every box
(`db_config:` / `  use_wal: true`), so the block goes INSIDE an existing
top-level `db_config:` mapping, between indented marker comments, as one more
key; without one it is appended as its own `db_config:`. Nothing else in the
file is touched, comments included, and removing it takes out only the
marked lines. The result is parsed again and must equal the operator's own
document plus exactly boxmunge's flush, or nothing is written.

YAML is read strictly: PyYAML keeps the last of two equal keys silently,
while CrowdSec refuses the file, so a repeated key is refused here too. A
file that is empty or holds only comments is an empty mapping. An
operator's own db_config.flush, a db_config written in flow style
(`db_config: {...}`) and anything that is not a mapping are refused.
"""
from __future__ import annotations

import re
from typing import Any

import yaml

from boxmunge.log_bounds.base import BoundsError

BEGIN = "# >>> boxmunge retention (logging.max_age; managed by retention-apply, do not edit)"
END = "# <<< boxmunge retention"
_DB_LINE = re.compile(r"db_config:[ \t]*(#.*)?")
_CHILD = re.compile(r"([ \t]+)\S")


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice in one mapping."""


def _mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict:
    seen: set = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"the key {key!r} is given twice (CrowdSec refuses that)",
                key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load(text: str, path) -> dict[str, Any]:
    """The document as a mapping ({} for an empty or comment-only file).
    Raises BoundsError for invalid YAML, a repeated key or a non-mapping."""
    try:
        doc = yaml.load(text, Loader=_StrictLoader) if text.strip() else None  # noqa: S506
    except yaml.YAMLError as e:
        raise BoundsError(f"{path} is not valid YAML ({e}); boxmunge will not edit it") from e
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        raise BoundsError(f"{path} is not a YAML mapping; boxmunge will not edit it")
    return doc


def split(text: str, path) -> str:
    """The file without boxmunge's marked lines (at any indentation). Raises
    BoundsError for markers that are not one BEGIN line then one END line."""
    lines = text.splitlines(keepends=True)
    begins = [i for i, line in enumerate(lines) if line.strip() == BEGIN]
    ends = [i for i, line in enumerate(lines) if line.strip() == END]
    if not begins and not ends:
        return text
    if len(begins) != 1 or len(ends) != 1 or ends[0] < begins[0]:
        raise BoundsError(f"{path} has boxmunge's retention markers out of order or "
                          f"repeated; remove the lines from '{BEGIN}' to '{END}' and run "
                          f"`sudo boxmunge-server retention-apply`")
    return "".join(lines[:begins[0]] + lines[ends[0] + 1:])


def operators_flush_age(doc: dict[str, Any]) -> str | None:
    """The operator's own db_config.flush.max_age, if any."""
    db = doc.get("db_config")
    flush = db.get("flush") if isinstance(db, dict) else None
    age = flush.get("max_age") if isinstance(flush, dict) else None
    return None if age is None else str(age)


def with_flush(rest: str, hours: int, path) -> str:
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
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    if "db_config" not in doc:
        lines += [f"{BEGIN}\n", "db_config:\n", "  flush:\n", f"    max_age: {hours}h\n",
                  f"{END}\n"]
    else:
        at = [i for i, line in enumerate(lines) if _DB_LINE.fullmatch(line.rstrip("\n"))]
        if len(at) != 1 or not (db is None or isinstance(db, dict)):
            raise BoundsError(f"{path}: its db_config is not a block mapping boxmunge can add "
                              f"a key to (flow style?); add `flush: {{max_age: {hours}h}}` "
                              f"under it yourself")
        pad = _indent(lines, at[0])
        lines[at[0] + 1:at[0] + 1] = [f"{pad}{BEGIN}\n", f"{pad}flush:\n",
                                      f"{pad}  max_age: {hours}h\n", f"{pad}{END}\n"]
    out = "".join(lines)
    merged = load(out, path)
    expected = dict(doc)
    expected["db_config"] = {**(db or {}), "flush": {"max_age": f"{hours}h"}}
    if merged != expected:
        raise BoundsError(f"{path}: adding boxmunge's flush setting would change more than "
                          f"that key; left as it is")
    return out


def _indent(lines: list[str], at: int) -> str:
    """The indentation of db_config's first child (two spaces when it has none)."""
    for line in lines[at + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _CHILD.match(line)
        return m[1] if m else "  "
    return "  "
