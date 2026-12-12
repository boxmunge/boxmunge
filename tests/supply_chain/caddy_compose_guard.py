# SPDX-License-Identifier: Apache-2.0
"""Finds every `docker compose` run on Caddy's stack in a module's source,
for test_caddy_digest.test_caddy_compose_calls_pick_up_override.

Two kinds of call run Compose there:
- a literal argv (`["docker", "compose", ...]`, also built by `+`) whose
  cwd or project_dir is Caddy's dir, or which names it with
  `--project-directory`. It must name no file (`-f`, `--file`, `--file=`),
  so Compose merges compose.override.yml itself;
- a compose helper (HELPERS) given Caddy's dir, project name or project
  directory. Its file list must be COMPOSE_FILES or a target's
  `compose_files`: left out, a helper runs compose.yml alone.

Caddy's dir is `paths.caddy`, `str()` of it or a path under it, a name
bound to one (plain or annotated assignment, in the function or at module
level), a parameter named for Caddy, or an update target's `project_dir`
(which may be Caddy's). Calls at module level count too.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

# name -> (index of the dir or project argument, whether it is a project
# name rather than a dir, index of the file list)
_DIR_HELPERS = ("compose_up", "compose_down", "compose_stop", "compose_logs",
                "compose_logs_capture", "compose_ps", "compose_config", "compose_pull",
                "compose_up_platform", "_platform_up", "started_images", "load_deployed_inventory", "_models")
HELPERS: dict[str, tuple[int, bool, int]] = {
    **{name: (0, False, 1) for name in _DIR_HELPERS},
    "compose_command": (0, True, 1),
    "recreate_project": (1, True, 2),
}
_DIR_KEYWORDS = ("project_dir", "cwd", "project_directory", "stack_dir")
_FILE_LISTS = frozenset({"COMPOSE_FILES", "list(COMPOSE_FILES)", "CADDY_COMPOSE_FILES",
                         "list(CADDY_COMPOSE_FILES)"})
CADDY_PROJECT = "caddy"


@dataclass(frozen=True)
class Found:
    function: str
    what: str  # the helper's name, or "argv"
    line: int
    problem: str | None


def _is_caddy_dir(expr: ast.expr | None, bound: frozenset[str]) -> bool:
    if isinstance(expr, ast.Attribute):
        return expr.attr in {"caddy", "project_dir"}
    if isinstance(expr, ast.Name):
        return expr.id in bound
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "str":
        return bool(expr.args) and _is_caddy_dir(expr.args[0], bound)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return _is_caddy_dir(expr.left, bound)
    return False


def _elements(expr: ast.expr, lists: dict[str, ast.expr]) -> list[ast.expr] | None:
    """The elements of a list literal, a name bound to one, or a `+` of them."""
    if isinstance(expr, ast.Name) and expr.id in lists:
        expr = lists[expr.id]
    if isinstance(expr, ast.List):
        return list(expr.elts)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left, right = _elements(expr.left, lists), _elements(expr.right, lists)
        if left is not None and right is not None:
            return left + right
        if left is not None:
            return left + [ast.Starred(value=expr.right)]  # unknown words: a file, maybe
    return None


def _word(e: ast.expr) -> str | None:
    return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None


def _argv_problem(elts: list[ast.expr]) -> str | None:
    for e in elts:
        word = _word(e)
        if word is None and isinstance(e, (ast.Starred, ast.Name, ast.Call)):
            return f"words compose cannot be checked: {ast.unparse(e)}"
        if word is not None and (word in {"-f", "--file"} or word.startswith("--file=")
                                 or (word.startswith("-f") and not word.startswith("--"))):
            return f"names a file ({word}): compose.override.yml would be left out"
    return None


def _arg(call: ast.Call, index: int, keywords: tuple[str, ...]) -> ast.expr | None:
    if len(call.args) > index and not any(isinstance(a, ast.Starred) for a in call.args[:index + 1]):
        return call.args[index]
    return next((k.value for k in call.keywords if k.arg in keywords), None)


def _helper(call: ast.Call, bound: frozenset[str]) -> tuple[str, str | None] | None:
    func = call.func
    name = func.id if isinstance(func, ast.Name) else (
        func.attr if isinstance(func, ast.Attribute) else None)
    if name not in HELPERS:
        return None
    where, is_project, files_at = HELPERS[name]
    target = _arg(call, where, ("project", "project_name") if is_project else _DIR_KEYWORDS)
    keywords = {k.arg: k.value for k in call.keywords}
    caddy = (_word(target) == CADDY_PROJECT if is_project else _is_caddy_dir(target, bound)) \
        or _word(keywords.get("project_name")) == CADDY_PROJECT \
        or _is_caddy_dir(keywords.get("project_directory"), bound)
    if not caddy:
        return None
    files = _arg(call, files_at, ("compose_files",))
    if files is None:
        return name, "no file list: the helper runs compose.yml alone"
    text = ast.unparse(files)
    if text in _FILE_LISTS or (isinstance(files, ast.Attribute) and files.attr == "compose_files"):
        return name, None
    return name, f"file list {text}, not COMPOSE_FILES"


def _bindings(body: list[ast.stmt], bound: frozenset[str],
              lists: dict[str, ast.expr]) -> tuple[frozenset[str], dict[str, ast.expr]]:
    names, lists = set(bound), dict(lists)
    nodes = [n for stmt in body for n in ast.walk(stmt)]
    for node in nodes:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if not isinstance(target, ast.Name):
            continue
        if _is_caddy_dir(value, frozenset(names)):
            names.add(target.id)
        if _elements(value, lists) is not None:
            lists[target.id] = value
    return frozenset(names), lists


def _calls(scope: ast.AST, name: str, bound: frozenset[str],
           lists: dict[str, ast.expr], found: dict[int, Found]) -> None:
    for node in ast.walk(scope):
        if not isinstance(node, ast.Call):
            continue
        helper = _helper(node, bound)
        if helper is not None:
            found[id(node)] = Found(name, helper[0], node.lineno, helper[1])
            continue
        keywords = {k.arg: k.value for k in node.keywords}
        cwd = keywords.get("cwd", keywords.get("project_dir"))
        for arg in node.args:
            elts = _elements(arg, lists)
            if elts is None or [_word(e) for e in elts[:2]] != ["docker", "compose"]:
                continue
            words = [_word(e) for e in elts]
            named = any(w == "--project-directory" and i + 1 < len(elts)
                        and _is_caddy_dir(elts[i + 1], bound) for i, w in enumerate(words))
            if _is_caddy_dir(cwd, bound) or named:
                found[id(node)] = Found(name, "argv", node.lineno, _argv_problem(elts))


def caddy_compose_calls(source: str) -> list[Found]:
    """Every call in `source` that runs Compose on Caddy's stack, by the
    innermost function holding it ("<module>" for none)."""
    tree = ast.parse(source)
    parent: dict[ast.AST, ast.AST] = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    fns = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    top = [s for s in tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                      ast.ClassDef))]
    scopes: dict[ast.AST, tuple[frozenset[str], dict[str, ast.expr]]] = {
        tree: _bindings(top, frozenset(), {})}
    found: dict[int, Found] = {}
    _calls(tree, "<module>", *scopes[tree], found)
    for fn in fns:  # ast.walk is breadth-first: an outer def comes before its inner ones
        outer = parent[fn]
        while outer not in scopes and outer is not tree:
            outer = parent[outer]
        bound, lists = scopes[outer]
        params = {a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)
                  if "caddy" in a.arg}
        scopes[fn] = _bindings(fn.body, bound | params, lists)
        _calls(fn, fn.name, *scopes[fn], found)  # an inner def, later, takes its own calls
    return sorted(found.values(), key=lambda f: f.line)
