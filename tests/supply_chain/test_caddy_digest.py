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

def _calls_on_the_caddy_dir(tree: ast.AST):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        values = [*node.args, *(k.value for k in node.keywords)]
        if any(isinstance(v, ast.Attribute) and v.attr == "caddy" for v in values):
            yield node


def test_caddy_compose_calls_pick_up_override() -> None:
    """A `docker compose` call in the Caddy dir either names no file (Compose
    then merges compose.override.yml itself: tests/integration/
    test_caddy_digest_start.py) or names both, through COMPOSE_FILES."""
    assert COMPOSE_FILES == ("compose.yml", "compose.override.yml")
    found = 0
    for path in sorted((REPO / "src" / "boxmunge").rglob("*.py")):
        for call in _calls_on_the_caddy_dir(ast.parse(path.read_text())):
            consts = {n.value for n in ast.walk(call) if isinstance(n, ast.Constant)}
            where = f"{path.relative_to(REPO)}:{call.lineno}"
            assert "-f" not in consts and "compose.yml" not in consts, where
            if isinstance(call.func, ast.Name) and call.func.id == "compose_up_platform":
                assert ast.unparse(call.args[1]) == "list(COMPOSE_FILES)", where
                found += 1
    assert found == 1  # userns bringup's Caddy start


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
