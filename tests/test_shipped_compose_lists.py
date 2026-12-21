# SPDX-License-Identifier: Apache-2.0
"""Every compose file the repository ships keeps each list entry whole.

In a YAML flow list, an unquoted comma ends the entry:
`tmpfs: [/tmp:rw,noexec,size=8m]` is three entries, and Docker refuses the
second ("invalid mount path: 'noexec'"). gate/compose.yml shipped like that,
so the gate never started; the gate container test starts it with
`docker run`, not through the file, and did not see it.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
_SKIP = {".git", ".venv", "node_modules", ".claude", ".cache", "dist", "build"}
# What a mount's option string leaves behind when a comma splits it.
_OPTION_FRAGMENT = re.compile(
    r"(rw|ro|exec|noexec|suid|nosuid|dev|nodev|z|Z|nocopy|volume-nocopy"
    r"|(size|mode|uid|gid|tmpfs-size|tmpfs-mode)=\S*)")


def _compose_files() -> list[Path]:
    found = []
    for path in sorted(REPO.rglob("*compose*.y*ml")):
        if _SKIP & set(path.relative_to(REPO).parts):
            continue
        if isinstance(doc := yaml.safe_load(path.read_text()), dict) and "services" in doc:
            found.append(path)
    return found


def _strings_in_lists(node: Any, where: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _strings_in_lists(value, f"{where}.{key}")
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, str):
                yield where, item
            else:
                yield from _strings_in_lists(item, where)


FILES = _compose_files()


def test_the_shipped_compose_files_are_found() -> None:
    names = {p.relative_to(REPO).as_posix() for p in FILES}
    assert {"gate/compose.yml", "system/compose.yml", "caddy/compose.yml"} <= names


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_no_list_entry_is_a_split_off_option(path: Path) -> None:
    doc = yaml.safe_load(path.read_text())
    split = [(where, item) for where, item in _strings_in_lists(doc)
             if _OPTION_FRAGMENT.fullmatch(item)]
    assert not split, f"{path.relative_to(REPO)}: quote the list entry these came from: {split}"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_every_tmpfs_entry_is_one_absolute_mount(path: Path) -> None:
    for name, service in (yaml.safe_load(path.read_text())["services"] or {}).items():
        tmpfs = (service or {}).get("tmpfs")
        if tmpfs is None:
            continue
        for entry in [tmpfs] if isinstance(tmpfs, str) else tmpfs:
            assert isinstance(entry, str) and entry.startswith("/"), (path, name, entry)


def test_the_gates_tmpfs_keeps_its_options() -> None:
    gate = yaml.safe_load((REPO / "gate" / "compose.yml").read_text())["services"]["gate"]
    assert gate["tmpfs"] == ["/tmp:rw,noexec,nosuid,nodev,size=8m"]
