# SPDX-License-Identifier: Apache-2.0
"""Every platform Compose stop goes through the lifecycle-hook reset helper."""
from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

from boxmunge import compose_stop

SRC = Path(compose_stop.__file__).parent
OPERATIONS = {"stop", "down"}
STOP_FUNCTIONS = {"compose_stop", "compose_down"}
GUARDED = "boxmunge.compose_stop."
BUILDERS = {"boxmunge.docker.compose_command"}
# The low-level definitions have no platform callers; only the guarded helper
# may construct a stop command for a platform operation.
COMMAND_SITES = {("docker.py", "compose_down"), ("docker.py", "compose_stop"),
                 ("compose_stop.py", "_stop")}
CALLERS = {
    "commands.health_state": "compose_down",
    "commands.pause_cmd": "compose_stop",
    "commands.project_delete_cmd": "compose_down",
    "commands.restore": "compose_down",
    "commands.self_test_cmd": "compose_down",
    "commands.unstage_cmd": "compose_down",
    "cve.quarantine": "compose_stop",
    "pause": "compose_stop",
    "stage_slot": "compose_down",
}


def _names(tree):
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0])
    return names


def _name(node, names):
    if isinstance(node, ast.Name):
        return names.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value, names)}.{node.attr}"
    return ""


def _compose(node, names, variables):
    if isinstance(node, ast.Name):
        return node.id in variables
    if isinstance(node, ast.Call):
        return _name(node.func, names) in BUILDERS
    if isinstance(node, (ast.List, ast.Tuple)):
        words = [item.value for item in node.elts if isinstance(item, ast.Constant)]
        return words[:2] == ["docker", "compose"] or any(
            isinstance(item, ast.Starred) and _compose(item.value, names, variables)
            for item in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _compose(node.left, names, variables) or _compose(node.right, names, variables)
    return False


def _stops(node):
    return any(isinstance(child, ast.Constant) and isinstance(child.value, str)
               and child.value in OPERATIONS for child in ast.walk(node))


def _problems(source, module):
    tree = ast.parse(source)
    names = _names(tree)
    problems = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "boxmunge.docker":
            if any(alias.name == "*" or alias.name in STOP_FUNCTIONS for alias in node.names):
                problems.add((node.lineno, "import stops from boxmunge.compose_stop"))
        if isinstance(node, (ast.Name, ast.Attribute)):
            resolved = _name(node, names)
            if resolved.rsplit(".", 1)[-1] in STOP_FUNCTIONS and not resolved.startswith(GUARDED):
                problems.add((node.lineno, "use boxmunge.compose_stop for platform stops"))

    scopes = [("<module>", tree)] + [(node.name, node) for node in ast.walk(tree)
                                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope, body in scopes:
        # The module scope covers only statements outside functions/classes.
        nodes = list(ast.walk(body)) if scope != "<module>" else [
            child for stmt in tree.body if not isinstance(stmt, (ast.FunctionDef, ast.ClassDef))
            for child in ast.walk(stmt)]
        variables = set()
        for node in nodes:
            if isinstance(node, ast.Assign) and _compose(node.value, names, variables):
                variables.update(target.id for target in node.targets if isinstance(target, ast.Name))
        for node in nodes:
            command = isinstance(node, (ast.List, ast.Tuple, ast.BinOp)) and _compose(node, names, variables)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                command |= (isinstance(node.func.value, ast.Name) and node.func.value.id in variables
                            and node.func.attr in {"append", "extend"})
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                command |= node.target.id in variables
            if command and _stops(node) and (module, scope) not in COMMAND_SITES:
                problems.add((node.lineno, "build stop commands only in compose_stop._stop"))
    return sorted(problems)


def test_every_compose_stop_uses_the_guarded_helper():
    problems = [(str(path.relative_to(SRC)), line, message) for path in SRC.rglob("*.py")
                for line, message in _problems(path.read_text(), str(path.relative_to(SRC)))]
    assert problems == [], problems


@pytest.mark.parametrize("module,function", CALLERS.items())
def test_stop_callers_import_the_guarded_helper(module, function):
    caller = importlib.import_module(f"boxmunge.{module}")
    assert getattr(caller, function) is getattr(compose_stop, function)


@pytest.mark.parametrize("source", [
    "from boxmunge.docker import compose_down as down\ndown(p, project_name='shop')",
    "from boxmunge import docker as d\nd = d.compose_stop",
    "import boxmunge.docker as d\nd.compose_down(p, project_name='shop')",
    "run(['docker', 'compose', '-p', 'shop', 'down'])",
    "from boxmunge.docker import compose_command as build\n"
    "cmd = build('shop', None)\ncmd.extend(['stop', '-t', '15'])\nrun(cmd)",
    "cmd = ['docker', 'compose']\ncmd += ['down']\nrun(cmd)",
    "from boxmunge.docker import compose_command\nrun([*compose_command('shop', None), 'down'])",
])
def test_census_reports_raw_stop_forms(source):
    assert _problems(source, "new_stop.py")
