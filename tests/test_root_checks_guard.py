# SPDX-License-Identifier: Apache-2.0
"""Every health check that needs root is in root_health.ROOT_CHECKS.

apid's worker runs as root, but sandboxed (systemd/boxmunge-apid-worker.service:
ProtectSystem=strict with only state/, logs/ and config/ui-state writable,
CAP_CHOWN/CAP_DAC_OVERRIDE/CAP_FOWNER only, no AF_NETLINK). A check that
branches on being root takes its root branch there and can misreport: the
audit-log check did, trying to lock upgrade-root/ (read-only in the sandbox)
and showing a false ERROR on the dashboard on every poll. The live-state
collector shows root's five-minute record for the checks in ROOT_CHECKS
instead of running them, so every root-needing check must be listed there.

This reads each check's source (and the same-module helpers it calls) for
the signs of needing root: a root branch (running_as_root, geteuid, getuid),
a PermissionError it handles, or a root-only tool it runs. A new check with
any of them fails here until it is added to ROOT_CHECKS, or given a branch
that is correct in the sandbox and listed in SANDBOX_SAFE with the reason.
"""
from __future__ import annotations

import ast
import importlib
import inspect
import textwrap
from pathlib import Path

from boxmunge import root_health
from boxmunge.commands import health_cmd
from boxmunge.paths import BoxPaths

ROOT_CALLS = {"running_as_root", "geteuid", "getuid"}
# Run as the first word of an argv list: each needs root, or netlink, or both.
ROOT_TOOLS = {"nft", "iptables", "ip6tables", "cscli", "fail2ban-client", "ufw",
              "auditctl", "sshd", "/usr/sbin/sshd"}
# Checks with a sign of root that are still right in the worker's sandbox.
# None today; a name here needs a line saying why.
SANDBOX_SAFE: dict[str, str] = {}


def _check_functions() -> dict[str, object]:
    """Each health check's name and the function it runs, from _checks' source."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(health_cmd._checks)))
    found: dict[str, object] = {}
    for entry in ast.walk(tree):
        if not (isinstance(entry, ast.Tuple) and len(entry.elts) == 2
                and isinstance(entry.elts[0], ast.Constant)):
            continue
        name, expr = entry.elts[0].value, entry.elts[1]
        for node in ast.walk(expr):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "_in"):
                module, func = (a.value for a in node.args[:2])
                found[name] = getattr(importlib.import_module(f"boxmunge.health_checks.{module}"), func)
                break
            if isinstance(node, ast.Name) and node.id.startswith("check_"):
                found[name] = getattr(health_cmd, node.id)
                break
    return found


def _signs(func) -> set[str]:
    """The signs of needing root in *func* and the same-module functions it calls."""
    module = inspect.getmodule(func)
    signs: set[str] = set()
    seen: set[str] = set()
    todo = [func]
    while todo:
        f = todo.pop()
        if f.__name__ in seen:
            continue
        seen.add(f.__name__)
        for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(f)))):
            if isinstance(node, ast.Call):
                called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if called in ROOT_CALLS:
                    signs.add(f"{called}()")
                callee = getattr(module, called, None) if called else None
                if inspect.isfunction(callee) and inspect.getmodule(callee) is module:
                    todo.append(callee)
            elif isinstance(node, ast.Name) and node.id == "PermissionError":
                signs.add("handles PermissionError")
            elif (isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant)
                  and node.elts[0].value in ROOT_TOOLS):
                signs.add(f"runs {node.elts[0].value}")
    return signs


def _needing_root() -> dict[str, set[str]]:
    return {name: signs for name, func in _check_functions().items() if (signs := _signs(func))}


def test_every_check_is_read():
    """Fail noisily if _checks' shape changes and the guard stops seeing checks."""
    names = [name for name, _ in health_cmd._checks(BoxPaths(root=Path("/nonexistent")))]
    assert set(_check_functions()) == set(names)


def test_every_check_needing_root_is_a_root_check():
    needing = _needing_root()
    # The guard must keep seeing the checks it exists for.
    assert {"audit-log", "ufw", "crowdsec-firewall", "sshd-deploy-env"} <= set(needing)
    missing = {name: sorted(signs) for name, signs in needing.items()
               if name not in root_health.ROOT_CHECKS and name not in SANDBOX_SAFE}
    assert not missing, (
        f"these checks need root but are not in root_health.ROOT_CHECKS, so apid's sandboxed "
        f"worker runs them and can misreport: {missing}")


def test_sandbox_safe_lists_only_checks_that_need_root():
    assert set(SANDBOX_SAFE) <= set(_needing_root())
