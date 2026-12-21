# SPDX-License-Identifier: Apache-2.0
"""Caddy runs its approved digest: the seed approves the release floor on a
box with no Caddy approval, and the render writes caddy/compose.override.yml,
which every Caddy `docker compose` call picks up."""
from __future__ import annotations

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
from tests.supply_chain.caddy_compose_guard import caddy_compose_calls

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
                 image_id=image_id, seen=(Seen(RUNNING, T0, T0),), last_failed=None, verified=None)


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
    assert entry.seen == (Seen(FLOOR_DIGEST, T0, T0),)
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
                 seen=(Seen(RUNNING, T0, T0),), last_failed=None, verified=None)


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

# Every Compose run on Caddy's stack, by module, function and how it runs
# (tests/supply_chain/caddy_compose_guard.py). A new one must be added here,
# and it is held to the rule: an argv names no file, a helper COMPOSE_FILES.
CADDY_COMPOSE_CALLS = sorted([
    ("commands/doctor.py", "run_doctor", "argv"),
    ("container_update.py", "image_services", "load_deployed_inventory"),
    ("container_update_apply.py", "recreate", "compose_up_platform"),
    ("docker.py", "_caddy_reload_now", "argv"),
    ("docker.py", "_caddy_reload_now", "argv"),   # with and without --force
    ("docker.py", "caddy_validate", "argv"),
    ("userns/bringup.py", "_platform", "_platform_up"),
])


def test_caddy_compose_calls_pick_up_override() -> None:
    """A `docker compose` argv in the Caddy dir names no file (Compose then
    merges compose.override.yml itself: tests/integration/
    test_caddy_digest_start.py); a compose helper given Caddy's stack names
    COMPOSE_FILES (or the update target's, which is that)."""
    assert COMPOSE_FILES == ("compose.yml", "compose.override.yml")
    seen, problems = [], []
    src = REPO / "src" / "boxmunge"
    for path in sorted(src.rglob("*.py")):
        rel = str(path.relative_to(src))
        for f in caddy_compose_calls(path.read_text()):
            seen.append((rel, f.function, f.what))
            if f.problem:
                problems.append(f"{rel}:{f.line} {f.what}: {f.problem}")
    assert not problems
    assert sorted(seen) == CADDY_COMPOSE_CALLS


_ARGV_CASES = [
    'def f(paths):\n    run(["docker", "compose", "-f", "x.yml", "ps"], cwd=str(paths.caddy))\n',
    'def f(paths):\n    run(["docker", "compose", "--file", "x"], cwd=paths.caddy / "sites")\n',
    'def f(paths):\n    d = paths.caddy\n    run(["docker", "compose", "--file=x"], cwd=d)\n',
    'def f(paths):\n    d: Path = paths.caddy\n    run(["docker", "compose", "-fx"], cwd=d)\n',
    'def f(t):\n    cmd = ["docker", "compose", "-f", "x"]\n    run(cmd, cwd=t.project_dir)\n',
    'def f(caddy_compose_dir):\n    run(["docker", "compose", "-f", "x"], cwd=caddy_compose_dir)\n',
    'def f(paths):\n    run(["docker", "compose"] + ["-f", "x"], cwd=paths.caddy)\n',
    'def f(paths, more):\n    run(["docker", "compose"] + more, cwd=paths.caddy)\n',
    'def f(paths):\n    run(["docker", "compose", "--project-directory", str(paths.caddy),'
    ' "-f", "x"])\n',
    'run(["docker", "compose", "-f", "x"], cwd=CADDY)\nCADDY = BoxPaths().caddy\n',
    'CADDY = BoxPaths().caddy\ndef f():\n    run(["docker", "compose", "-f", "x"], cwd=CADDY)\n',
    'def f(paths):\n    def g():\n        run(["docker", "compose", "-f", "x"], cwd=paths.caddy)\n',
]
_HELPER_CASES = [
    'def f(paths):\n    compose_up_platform(paths.caddy, ["compose.yml"], "caddy", build=False)\n',
    'def f(paths):\n    compose_pull(paths.caddy, project_name="caddy")\n',
    'def f(paths):\n    compose_down(project_dir=paths.caddy, compose_files=["compose.yml"],'
    ' project_name="caddy")\n',
    'def f(x):\n    compose_ps(x, ["compose.yml"], project_name="caddy")\n',
    'def f(x, paths):\n    compose_up(x, None, project_name="p", project_directory=paths.caddy)\n',
    'def f(paths):\n    compose_command("caddy", ["compose.yml"])\n',
    'def f(paths):\n    recreate_project(paths, "caddy", ["compose.yml"], component="c")\n',
    'def f(t):\n    load_deployed_inventory(t.project_dir, ["compose.yml"], t.name)\n',
    'compose_stop(BoxPaths().caddy, project_name="caddy")\n',
]


@pytest.mark.parametrize("code", _ARGV_CASES + _HELPER_CASES)
def test_the_guard_finds_each_spelling_and_its_problem(code: str) -> None:
    found = caddy_compose_calls(code)
    assert len(found) == 1 and found[0].problem, found


@pytest.mark.parametrize("code", [
    'def f(paths):\n    compose_up_platform(paths.caddy, list(COMPOSE_FILES), "caddy")\n',
    'def f(t):\n    compose_pull(t.project_dir, compose_files=t.compose_files,'
    ' project_name=t.name)\n',
    'def f(paths):\n    run(["docker", "compose", "exec", "caddy"], cwd=paths.caddy)\n',
])
def test_the_guard_passes_the_rule(code: str) -> None:
    found = caddy_compose_calls(code)
    assert len(found) == 1 and found[0].problem is None, found


@pytest.mark.parametrize("code", [
    'def f(canary):\n    run(["docker", "compose", "-f", "compose.yml"], cwd=canary)\n',
    'def f(paths, p):\n    compose_up(paths.project_dir(p), ["compose.yml"], project_name=p)\n',
    'def f(paths, t):\n    recreate_project(paths, t.name, ["compose.yml"], component="c")\n',
])
def test_the_guard_leaves_other_dirs_alone(code: str) -> None:
    assert caddy_compose_calls(code) == []


def test_the_caddy_update_target_runs_both_files(paths: BoxPaths) -> None:
    from boxmunge.container_update_targets import _build_caddy_target
    assert _build_caddy_target(
        paths, {"security": {"cooldown_hours": 24}}).compose_files == list(COMPOSE_FILES)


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


def _config(paths: BoxPaths, text: str) -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n" + text)


def test_http3_on_by_default_publishes_what_compose_yml_says(box: BoxPaths) -> None:
    _config(box, "")
    seed(box, FLOOR, T0)
    assert "ports" not in _override(box)["services"]["caddy"]


def test_http3_off_leaves_udp_443_out(box: BoxPaths) -> None:
    """For a box where another service holds UDP 443 (bootstrap/caddy-edge.sh):
    Compose's !override replaces compose.yml's ports instead of adding to them."""
    _config(box, "http3: {enabled: false}\n")
    seed(box, FLOOR, T0)
    text = (box.caddy / "compose.override.yml").read_text()
    assert text.endswith('    ports: !override\n      - "80:80"\n      - "443:443"\n')

    class Loader(yaml.SafeLoader):
        pass
    Loader.add_constructor("!override", lambda loader, node: loader.construct_sequence(node))
    doc = yaml.load(text, Loader=Loader)  # noqa: S506 -- SafeLoader subclass
    assert doc["services"]["caddy"]["ports"] == ["80:80", "443:443"]
    assert doc["services"]["caddy"]["image"] == f"docker.io/library/caddy@{FLOOR_DIGEST}"


def test_a_malformed_http3_setting_refuses_to_render(box: BoxPaths) -> None:
    _config(box, "http3: {enabled: maybe}\n")
    with pytest.raises(StateError, match="http3"):
        seed(box, FLOOR, T0)
