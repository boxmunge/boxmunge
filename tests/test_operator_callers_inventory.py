# SPDX-License-Identifier: Apache-2.0
"""Every place that acts as the box's operator, with its rule for project keys.

Three things carry the operator's standing without a session's identity: the
root service's operator client (local_rpc.Operator), a direct
Client.call("operator", ...), and Principal.operator(...). A new caller fails
here until it is listed with the rule that keeps a project key out.
"""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
LOCAL_RPC = "api/local_rpc.py"

CLIENT = "local_rpc.Operator"
CALL = 'Client.call("operator")'
PRINCIPAL = "Principal.operator("

# (caller, what it uses): (number of uses, rule). Section 3.6.1 of the design.
TABLE = {
    ("commands/ui_cmd.py", CLIENT): (1, "refused in a project key's session"),
    ("app_health.py", CALL): (1, "a project key: its own project only"),
    ("api/ui_digest.py", CALL): (1, "the timer and the owner only"),
    ("api/root_requests.py", PRINCIPAL): (1, "the owner's key only, except app.health"),
    ("api/security_views.py", PRINCIPAL): (1, "the owner only"),
    ("commands/action_call.py", PRINCIPAL): (1, "becomes the session's principal"),
    ("commands/job_cmd.py", PRINCIPAL): (1, "becomes the session's principal"),
    ("commands/ui_cmd.py", PRINCIPAL): (1, "becomes the session's principal"),
    ("commands/supply_chain_decide.py", PRINCIPAL): (1, "becomes the session's principal"),
    ("api/ceremonies.py", PRINCIPAL): (1, "a stored operator id, never for new work"),
    ("api/job_worker.py", PRINCIPAL): (1, "a stored operator id, never for new work"),
    ("holds/actions.py", PRINCIPAL): (1, "root only"),
    ("commands/retention_apply_cmd.py", PRINCIPAL): (1, "root only"),
    ("ui_config.py", PRINCIPAL): (1, "root only"),
}
# In the code but not in the design's table yet; it moves up when that is updated.
NOT_IN_TABLE = {
    ("commands/ui_walls.py", CLIENT): (1, "root only: the command and the root service both check"),
}


def _attribute(node, value: str, attr: str) -> bool:
    return (isinstance(node, ast.Attribute) and node.attr == attr
            and isinstance(node.value, ast.Name) and node.value.id == value)


def _uses(text: str) -> Counter:
    """How often a module imports the operator client, calls the operator
    operation, refers to Principal.operator, or builds that kind directly."""
    found: Counter = Counter()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("local_rpc"):
            found[CLIENT] += sum(alias.name in ("Operator", "*") for alias in node.names)
        elif _attribute(node, "local_rpc", "Operator"):
            found[CLIENT] += 1
        elif _attribute(node, "Principal", "operator"):
            found[PRINCIPAL] += 1
        elif isinstance(node, ast.Call):
            arguments = [*node.args, *(k.value for k in node.keywords)]
            if (isinstance(node.func, ast.Attribute) and node.func.attr == "call"
                    and any(isinstance(a, ast.Constant) and a.value == "operator" for a in arguments)):
                found[CALL] += 1
            if (isinstance(node.func, ast.Name) and node.func.id == "Principal"
                    and any(_attribute(a, "PrincipalKind", "OPERATOR") for a in arguments)):
                found[PRINCIPAL] += 1
    return +found


def _callers() -> dict[tuple[str, str], int]:
    return {(path.relative_to(SRC).as_posix(), use): count
            for path in sorted(SRC.rglob("*.py")) if path != SRC / LOCAL_RPC
            for use, count in _uses(path.read_text(encoding="utf-8")).items()}


def test_every_operator_caller_is_in_the_inventory():
    assert not TABLE.keys() & NOT_IN_TABLE.keys()
    assert _callers() == {key: count for key, (count, _) in (TABLE | NOT_IN_TABLE).items()}


def test_the_operator_client_is_the_only_other_user_of_the_operation():
    tree = ast.parse((SRC / LOCAL_RPC).read_text(encoding="utf-8"))
    client = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Operator")
    whole, inside = _uses(ast.unparse(tree)), _uses(ast.unparse(client))
    assert whole == inside and set(whole) == {CALL}


def test_the_scan_sees_each_form():
    assert _uses("from boxmunge.api.local_rpc import Operator as O") == {CLIENT: 1}
    assert _uses("from boxmunge.api import local_rpc\nlocal_rpc.Operator()") == {CLIENT: 1}
    assert _uses("Client(path).call('operator', {})") == {CALL: 1}
    assert _uses("c.call(op='operator')") == {CALL: 1}
    assert _uses("make = Principal.operator") == {PRINCIPAL: 1}
    assert _uses("Principal(PrincipalKind.OPERATOR, 'ssh')") == {PRINCIPAL: 1}
    assert not _uses("from boxmunge.api.local_rpc import Client\nClient().call('verify', {})")
