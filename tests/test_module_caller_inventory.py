# SPDX-License-Identifier: Apache-2.0
"""Every module under src/boxmunge has a caller: another module imports it or
names it (`python -m boxmunge.x`, importlib), or a unit, script or entry point
runs it. A module only its own tests reach is code that never runs on a box,
as identity.auth_sites was for 0.14.0-rc.1: written and tested, never wired,
so no auth host was ever served. Wire a new module in, or list it in
UNCALLED with the reason it has no caller yet.
"""
from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
# Files outside src/ that run modules by name (units, scripts, the installer, entry points).
RUNNERS = ("pyproject.toml", "Makefile", "install.sh", "bootstrap", "scripts", "systemd", "system")

UNCALLED = {
    "boxmunge.__main__": "`python -m boxmunge`, run by name only",
    "boxmunge.commands.release_check": "a project key's release check; the shell and MCP parcel that calls it lands next",
    "boxmunge.git_mirror": "git-source v2's mirror primitives, tested ahead of the deploy path that calls them",
    "boxmunge.access.session": "who a deploy session is; the shell and the MCP server resolve it once commands are scoped",
    "boxmunge.tui.widgets": "TUI widgets no screen uses yet",
}


def _module(path: Path) -> str:
    parts = list(path.relative_to(SRC).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _references(path: Path) -> tuple[set[str], set[str]]:
    """(names imported or quoted, prefixes of names built at run time) in one file."""
    names, prefixes = set(), set()
    package = _module(path) if path.name == "__init__.py" else _module(path).rpartition(".")[0]
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                up = package.split(".")[: len(package.split(".")) - (node.level - 1)]
                base = ".".join(up + ([base] if base else []))
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("boxmunge."):
            names.add(node.value)
        elif (isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant)
              and str(node.values[0].value).startswith("boxmunge.")):
            prefixes.add(str(node.values[0].value))      # importlib.import_module(f"boxmunge.pkg.{name}")
    return names, prefixes


def _runner_text() -> str:
    texts = []
    for entry in RUNNERS:
        root = REPO / entry
        for path in ([root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())):
            texts.append(path.read_text(encoding="utf-8", errors="ignore"))
    return "\n".join(texts)


def _uncalled() -> list[str]:
    files = {path: _module(path) for path in (SRC / "boxmunge").rglob("*.py")}
    names, prefixes = set(), set()
    for path, module in files.items():
        found, built = _references(path)
        names |= {n for n in found if n != module}
        prefixes |= built
    runners = _runner_text()
    return sorted(module for module in files.values()
                  if module not in names and not any(n.startswith(module + ".") for n in names)
                  and not any(module.startswith(p) for p in prefixes) and module not in runners)


def test_every_module_has_a_caller():
    stray = [m for m in _uncalled() if m not in UNCALLED]
    assert not stray, ("These modules have no caller outside their tests, so they never run on a box: "
                       f"{stray}. Wire each in, or list it in UNCALLED with the reason.")


def test_every_listed_module_still_lacks_a_caller():
    called = sorted(set(UNCALLED) - set(_uncalled()))
    assert not called, f"These now have a caller; remove them from UNCALLED: {called}"
