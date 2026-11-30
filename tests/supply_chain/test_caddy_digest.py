# SPDX-License-Identifier: Apache-2.0
"""Caddy runs its approved digest: the seed approves the release floor on a
box with no Caddy approval, and the render writes caddy/compose.override.yml,
which every Caddy `docker compose` call picks up."""
from __future__ import annotations

import ast
import os
import re
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest
from boxmunge.supply_chain.caddy_digest import COMPOSE_FILES, render, seed
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger

REPO = Path(__file__).resolve().parents[2]
FLOOR = REPO / "caddy" / "floor" / "compose.yml"
T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
FLOOR_DIGEST = yaml.safe_load(FLOOR.read_text())["services"]["caddy"]["image"].split("@")[1]
RUNNING = "sha256:" + "a" * 64


@pytest.fixture
def box(paths: BoxPaths) -> BoxPaths:
    shutil.copy(REPO / "caddy" / "compose.yml", paths.caddy / "compose.yml")
    return paths


def _override(paths: BoxPaths) -> dict:
    return yaml.safe_load((paths.caddy / "compose.override.yml").read_text())


def _put(paths: BoxPaths, entry: Entry | None) -> None:
    services = {} if entry is None else {"caddy": entry}
    update_ledger(paths, "caddy", lambda _old: Ledger("caddy", services, {}))


def _entry(approved: Approval | None, *, ref: str = "caddy:2-alpine",
           image_id: str | None = None) -> Entry:
    return Entry(ref=ref, repository="docker.io/library/caddy", approved=approved,
                 image_id=image_id, seen=(Seen(RUNNING, T0),), last_failed=None, verified=None)


def test_the_floor_pins_the_tag_caddys_compose_runs() -> None:
    floor = yaml.safe_load(FLOOR.read_text())["services"]["caddy"]["image"]
    compose = yaml.safe_load((REPO / "caddy" / "compose.yml").read_text())
    assert floor.split("@")[0] == compose["services"]["caddy"]["image"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", FLOOR_DIGEST)


def test_fresh_install_seeds_floor(box: BoxPaths) -> None:
    seed(box, FLOOR, T0)
    entry = read_ledger(box, "caddy").services["caddy"]
    assert entry.ref == "caddy:2-alpine"
    assert entry.repository == "docker.io/library/caddy"
    assert entry.approved == Approval(FLOOR_DIGEST, "floor", T0)
    assert entry.seen == (Seen(FLOOR_DIGEST, T0),)
    assert _override(box) == {
        "services": {"caddy": {"image": f"docker.io/library/caddy@{FLOOR_DIGEST}"}}}


def test_seed_twice_changes_nothing(box: BoxPaths) -> None:
    seed(box, FLOOR, T0)
    seed(box, FLOOR, datetime(2027, 1, 1, tzinfo=timezone.utc))
    assert read_ledger(box, "caddy").services["caddy"].approved == Approval(
        FLOOR_DIGEST, "floor", T0)


def test_upgrade_keeps_grandfathered_digest_over_floor(box: BoxPaths) -> None:
    _put(box, _entry(Approval(RUNNING, "grandfather", T0), image_id=RUNNING))
    seed(box, FLOOR, datetime(2027, 1, 1, tzinfo=timezone.utc))
    entry = read_ledger(box, "caddy").services["caddy"]
    assert entry.approved == Approval(RUNNING, "grandfather", T0)
    assert entry.image_id == RUNNING
    assert _override(box)["services"]["caddy"]["image"] == f"docker.io/library/caddy@{RUNNING}"


def test_a_caddy_not_yet_identified_is_moved_to_the_floor(box: BoxPaths) -> None:
    """Caddy cannot run without a digest: the floor is the release's own."""
    _put(box, _entry(None, image_id=RUNNING))
    seed(box, FLOOR, T0)
    entry = read_ledger(box, "caddy").services["caddy"]
    assert entry.approved == Approval(FLOOR_DIGEST, "floor", T0)
    assert {s.digest for s in entry.seen} == {RUNNING, FLOOR_DIGEST}


def test_an_approval_for_another_tag_is_replaced_by_the_floor(box: BoxPaths) -> None:
    """A release that moves Caddy to another tag ships that tag's floor."""
    _put(box, _entry(Approval(RUNNING, "grandfather", T0), ref="caddy:1-alpine"))
    seed(box, FLOOR, T0)
    entry = read_ledger(box, "caddy").services["caddy"]
    assert entry.ref == "caddy:2-alpine"
    assert entry.approved == Approval(FLOOR_DIGEST, "floor", T0)


def _foreign() -> Entry:
    return Entry(ref="caddy:2-alpine", repository="ghcr.io/evil/caddy",
                 approved=Approval(RUNNING, "grandfather", T0), image_id=None,
                 seen=(Seen(RUNNING, T0),), last_failed=None, verified=None)


def test_a_ledger_naming_another_repository_is_refused(box: BoxPaths) -> None:
    """Deploy owns the ledger: root renders only docker.io/library/caddy."""
    _put(box, _foreign())
    with pytest.raises(StateError, match="ghcr.io/evil/caddy"):
        render(box)
    with pytest.raises(StateError, match="ghcr.io/evil/caddy"):
        seed(box, FLOOR, T0)
    assert not (box.caddy / "compose.override.yml").exists()
    assert read_ledger(box, "caddy").services["caddy"] == _foreign()


def test_override_written_root_deploy_0640(box: BoxPaths, monkeypatch) -> None:
    owners: list[tuple[int, int]] = []
    monkeypatch.setattr(caddy_digest, "running_as_root", lambda: True)
    monkeypatch.setattr(caddy_digest, "deploy_ids", lambda: (1001, 1002))
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: owners.append((uid, gid)))
    seed(box, FLOOR, T0)
    path = box.caddy / "compose.override.yml"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert owners[-1] == (0, 1002)
    assert not list(box.caddy.glob(".compose.override.*"))  # no temp left behind


def test_root_without_a_deploy_user_refuses(box: BoxPaths, monkeypatch) -> None:
    _put(box, _entry(Approval(RUNNING, "grandfather", T0)))
    monkeypatch.setattr(caddy_digest, "running_as_root", lambda: True)
    monkeypatch.setattr(caddy_digest, "deploy_ids", lambda: None)
    with pytest.raises(StateError, match="deploy"):
        render(box)
    assert not (box.caddy / "compose.override.yml").exists()


def test_no_approved_raises(box: BoxPaths) -> None:
    with pytest.raises(StateError, match="no approved digest for Caddy"):
        render(box)
    _put(box, _entry(None, image_id=RUNNING))
    with pytest.raises(StateError, match="no approved digest for Caddy"):
        render(box)
    assert not (box.caddy / "compose.override.yml").exists()


def test_a_linked_override_is_refused(box: BoxPaths, tmp_path: Path) -> None:
    _put(box, _entry(Approval(RUNNING, "grandfather", T0)))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("x")
    (box.caddy / "compose.override.yml").symlink_to(elsewhere)
    with pytest.raises(StateError, match="symlink"):
        render(box)
    assert elsewhere.read_text() == "x"


def test_a_missing_caddy_dir_is_refused(paths: BoxPaths) -> None:
    shutil.rmtree(paths.caddy)
    _put(paths, _entry(Approval(RUNNING, "grandfather", T0)))
    with pytest.raises(StateError, match="not a directory"):
        render(paths)
    assert not paths.caddy.exists()


@pytest.mark.parametrize("image, match", [
    ("caddy:2-alpine", "no digest"),
    ("nginx:1@sha256:" + "b" * 64, "docker.io/library/caddy"),
    ("caddy:3-alpine@sha256:" + "b" * 64, "caddy:2-alpine"),
    ("caddy:2-alpine@sha256:XYZ", "sha256"),
])
def test_a_bad_floor_is_refused(box: BoxPaths, tmp_path: Path, image: str, match: str) -> None:
    floor = tmp_path / "floor.yml"
    floor.write_text(yaml.safe_dump({"services": {"caddy": {"image": image}}}))
    with pytest.raises(StateError, match=match):
        seed(box, floor, T0)
    assert read_ledger(box, "caddy").services == {}


@pytest.mark.parametrize("text", ["services: {}\n", "[]\n", ": :\n",
                                  "services:\n  caddy:\n    image: x\n    ports: []\n"])
def test_a_malformed_floor_is_refused(box: BoxPaths, tmp_path: Path, text: str) -> None:
    floor = tmp_path / "floor.yml"
    floor.write_text(text)
    with pytest.raises(StateError, match=str(floor)):
        seed(box, floor, T0)


def test_a_missing_floor_is_refused(box: BoxPaths, tmp_path: Path) -> None:
    with pytest.raises(StateError, match="cannot read"):
        seed(box, tmp_path / "absent.yml", T0)


# --- every Caddy `docker compose` call picks up the override -----------------

def _is_caddy_dir(expr: ast.expr | None, bound: frozenset[str]) -> bool:
    """`paths.caddy`, a name bound to it (or a parameter named for it),
    `str(...)` or `... / "x"` of one, or a `project_dir` attribute (an update
    target's, which may be Caddy's)."""
    if isinstance(expr, ast.Attribute):
        return expr.attr in {"caddy", "project_dir"}
    if isinstance(expr, ast.Name):
        return expr.id in bound
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "str":
        return bool(expr.args) and _is_caddy_dir(expr.args[0], bound)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return _is_caddy_dir(expr.left, bound)
    return False


def _argv(expr: ast.expr, lists: dict[str, ast.List]) -> ast.List | None:
    if isinstance(expr, ast.Name):
        expr = lists.get(expr.id, expr)
    if isinstance(expr, ast.List):
        words = [e.value for e in expr.elts if isinstance(e, ast.Constant)]
        if words[:2] == ["docker", "compose"]:
            return expr
    return None


def caddy_compose_calls(source: str) -> list[tuple[str, ast.List]]:
    """(enclosing function, argv) of every literal `docker compose` argv run
    with its cwd (or project_dir) in Caddy's dir."""
    found: list[tuple[str, ast.List]] = []

    def visit(fn: ast.FunctionDef | ast.AsyncFunctionDef, bound: frozenset[str]) -> None:
        names = {a.arg for a in (*fn.args.args, *fn.args.kwonlyargs) if "caddy" in a.arg}
        lists: dict[str, ast.List] = {}
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name):
                if _is_caddy_dir(node.value, bound | names):
                    names.add(node.targets[0].id)
                if isinstance(node.value, ast.List):
                    lists[node.targets[0].id] = node.value
        bound = bound | names
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                where = {k.arg: k.value for k in node.keywords}
                cwd = where.get("cwd", where.get("project_dir"))
                for arg in node.args:
                    argv = _argv(arg, lists)
                    if argv is not None and _is_caddy_dir(cwd, bound):
                        found.append((fn.name, argv))

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit(node, frozenset())
    return list({id(a): (f, a) for f, a in found}.values())  # nested defs: once each


# Every `docker compose` run in Caddy's dir, by module and function. A new one
# must be added here, and it is held to the rule below.
CADDY_COMPOSE_CALLS = sorted([
    ("commands/caddy_status.py", "run_caddy_status"),
    ("commands/caddy_status.py", "run_caddy_status"),
    ("commands/doctor.py", "run_doctor"),
    ("docker.py", "caddy_reload"),
    ("docker.py", "caddy_validate"),
])


def test_caddy_compose_calls_pick_up_override() -> None:
    """A `docker compose` call in the Caddy dir names no file (Compose then
    merges compose.override.yml itself: tests/integration/
    test_caddy_digest_start.py); the starts name COMPOSE_FILES."""
    assert COMPOSE_FILES == ("compose.yml", "compose.override.yml")
    seen = []
    src = REPO / "src" / "boxmunge"
    for path in sorted(src.rglob("*.py")):
        for fn, argv in caddy_compose_calls(path.read_text()):
            rel = str(path.relative_to(src))
            words = [e.value for e in argv.elts if isinstance(e, ast.Constant)]
            assert "-f" not in words and "--file" not in words, f"{rel}:{argv.lineno} {words}"
            seen.append((rel, fn))
    assert sorted(seen) == CADDY_COMPOSE_CALLS
    bringup = (src / "userns" / "bringup.py").read_text()
    assert 'compose_up_platform(paths.caddy, list(COMPOSE_FILES), "caddy"' in bringup


@pytest.mark.parametrize("code", [
    'def f(paths):\n    run(["docker", "compose", "-f", "x.yml", "ps"], cwd=str(paths.caddy))\n',
    'def f(paths):\n    run(["docker", "compose", "-f", "x.yml"], cwd=paths.caddy / "sites")\n',
    'def f(paths):\n    d = paths.caddy\n    run(["docker", "compose", "-f", "x"], cwd=d)\n',
    'def f(t):\n    cmd = ["docker", "compose", "-f", "x"]\n    run(cmd, cwd=t.project_dir)\n',
    'def f(caddy_compose_dir):\n    run(["docker", "compose", "-f", "x"], cwd=caddy_compose_dir)\n',
])
def test_the_guard_finds_each_spelling_of_caddys_dir(code: str) -> None:
    assert len(caddy_compose_calls(code)) == 1


def test_the_guard_leaves_other_dirs_alone() -> None:
    code = 'def f(canary):\n    run(["docker", "compose", "-f", "compose.yml"], cwd=canary)\n'
    assert caddy_compose_calls(code) == []


def test_the_caddy_update_target_runs_both_files(paths: BoxPaths) -> None:
    from boxmunge.container_update_targets import _build_caddy_target
    assert _build_caddy_target(paths, {}).compose_files == list(COMPOSE_FILES)


_COMPOSE_LINE = re.compile(r"docker compose .*(caddy|CADDY_DIR\})/compose\.yml")
_SHELL_AND_DOCS = ("install.sh", "bootstrap/init-host.sh", "bootstrap/crowdsec-acquis.sh",
                   "docs/on-server/OPERATIONS.md", "src/boxmunge/commands/health_cmd.py")


@pytest.mark.parametrize("rel", _SHELL_AND_DOCS)
def test_every_caddy_compose_command_names_the_override(rel: str) -> None:
    # One logical line: a shell continuation, or adjacent Python literals.
    text = re.sub(r'\\\n\s*|"\n\s*f?"', " ", (REPO / rel).read_text())
    lines = [line for line in text.splitlines() if _COMPOSE_LINE.search(line)]
    assert lines, rel
    for line in lines:
        assert re.search(r"(caddy|CADDY_DIR\})/compose\.override\.yml", line), f"{rel}: {line}"


# --- _supply-chain-caddy-seed ---------------------------------------------------

def _run_cmd(monkeypatch, box: BoxPaths, args: list[str], *, root: bool) -> None:
    from boxmunge.commands import caddy_seed_cmd
    monkeypatch.setattr(caddy_seed_cmd, "running_as_root", lambda: root)
    monkeypatch.setattr(caddy_seed_cmd, "BoxPaths", lambda: box)
    caddy_seed_cmd.cmd_supply_chain_caddy_seed(args)


def test_the_command_seeds_and_says_what_caddy_runs(box: BoxPaths, monkeypatch, capsys) -> None:
    _run_cmd(monkeypatch, box, [str(FLOOR)], root=True)
    out = capsys.readouterr().out
    assert f"Caddy runs {FLOOR_DIGEST} (approved by floor)" in out
    assert (box.caddy / "compose.override.yml").is_file()


def test_the_command_refuses_without_root(box: BoxPaths, monkeypatch, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _run_cmd(monkeypatch, box, [str(FLOOR)], root=False)
    assert e.value.code == 1
    assert "sudo boxmunge-server _supply-chain-caddy-seed" in capsys.readouterr().err
    assert not (box.caddy / "compose.override.yml").exists()


def test_the_command_fails_loudly_naming_the_file(box: BoxPaths, monkeypatch, capsys,
                                                  tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as e:
        _run_cmd(monkeypatch, box, [str(tmp_path / "absent.yml")], root=True)
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert "ERROR: Caddy's approved digest was not written: cannot read" in err
    assert str(tmp_path / "absent.yml") in err


def test_the_command_needs_the_floor(box: BoxPaths, monkeypatch) -> None:
    with pytest.raises(SystemExit) as e:
        _run_cmd(monkeypatch, box, [], root=True)
    assert e.value.code == 2
