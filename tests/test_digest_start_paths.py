# SPDX-License-Identifier: Apache-2.0
"""Every production start runs the digest identity check (supply_chain.start_check).

The approved digests live in production's overlay beside the image pins,
and every production start keeps that overlay as
tests/test_image_pin_start_paths.py places it (that test enumerates the
starts from the source, so a new one is placed there). Each of them that
runs `compose up` goes through compose_guard.compose_up_checked, which
checks the digests with the pins: for production only, under the same
`switching` rule (a deploy's start, or an install transaction), before
Compose runs.
"""
from __future__ import annotations

import ast
from types import SimpleNamespace

import pytest

from boxmunge import compose_guard
from boxmunge.compose_guard import ComposeRefused, compose_up_checked
from tests.test_image_pin_start_paths import (
    CONTAINERS, STAGING, STARTS, _calls_made, _functions, _starts, _trees,
)

P = "shop"
FILES = ["compose.yml", "compose.boxmunge.yml"]


# Production starts that start nothing themselves: what starts after them is
# a start of its own, placed in STARTS.
STARTS_NOTHING = {
    ("commands/upgrade_offline.py", "regenerate_offline"):
        "records the regenerated overlay; the upgrade's restart starts the project",
    ("commands/upgrade_steps.py", "_record_bind_sources"):
        "records the overlay its caller rendered; nothing starts here",
}


def _index(trees: dict[str, ast.Module]) -> dict[str, dict[str, tuple[str, ast.FunctionDef]]]:
    """Per module, the functions a bare name in it calls: its own, and
    those it imports by that name from another boxmunge module."""
    own = {rel: _functions(tree) for rel, tree in trees.items()}
    index: dict[str, dict[str, tuple[str, ast.FunctionDef]]] = {}
    for rel, tree in trees.items():
        names = {name: (rel, fn) for name, fn in own[rel].items()}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("boxmunge."):
                target = node.module.removeprefix("boxmunge.").replace(".", "/") + ".py"
                for alias in node.names:
                    if target in own and alias.name in own[target]:
                        names.setdefault(alias.asname or alias.name,
                                         (target, own[target][alias.name]))
        index[rel] = names
    return index


def _reaches_up(rel: str, fn: str,
                index: dict[str, dict[str, tuple[str, ast.FunctionDef]]]) -> bool:
    """`fn` of `rel` calls compose_up_checked, itself or through the
    functions it calls."""
    todo, seen = [(rel, index[rel][fn][1])], set()
    while todo:
        module, node = todo.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        for called in _calls_made(node):
            if called == "compose_up_checked":
                return True
            if called in index[module]:
                todo.append(index[module][called])
    return False


def test_every_prod_start_path_goes_through_the_checked_up() -> None:
    """Each production start that runs `compose up` reaches it through
    compose_up_checked, which checks the digests; the existing-container
    starts run what their containers were created with, and backup's
    one-off, which may run an image by name, checks the digest itself."""
    assert set(_starts()) == set(STARTS)
    trees = _trees()
    index = _index(trees)
    composed = {start: group for start, group in STARTS.items()
                if group not in (STAGING, CONTAINERS)}
    assert {start: _reaches_up(*start, index)
            for start in composed} == {start: start not in STARTS_NOTHING
                                       for start in composed}
    offline = _functions(trees["backup_offline.py"])["run_offline"]
    assert "digest_identity_problem" in _calls_made(offline)


@pytest.fixture
def guarded(paths, monkeypatch):
    """compose_up_checked down to its image checks; records what each was asked."""
    asked: dict[str, list] = {"pins": [], "digests": [], "up": []}
    paths.project_dir(P).mkdir(parents=True)
    paths.project_compose_override(P).write_text("services: {}\n")
    model = {"services": {"db": {"image": "postgres:16-alpine"}}}
    monkeypatch.setattr(compose_guard, "check_start",
                        lambda *a, **kw: SimpleNamespace(model=model))
    monkeypatch.setattr(compose_guard.up_steps, "restore_build_names", lambda *a: None)
    monkeypatch.setattr(compose_guard.docker_containers, "absent_images", lambda images: [])
    monkeypatch.setattr(compose_guard, "staging_target", lambda *a: SimpleNamespace(
        cwd=paths.project_dir(P), project_directory=None, env_file=None, files=FILES,
        project_name=f"{P}-staging"))
    monkeypatch.setattr(compose_guard, "slot_dir", lambda *a: paths.project_dir(P))

    def check(name, answer=None):
        def run(paths_, project, overlay, starting, *, switching):
            asked[name].append((project, overlay, set(starting), switching))
            return answer
        return run
    monkeypatch.setattr(compose_guard, "pinned_image_problem", check("pins"))
    monkeypatch.setattr(compose_guard, "digest_identity_problem", check("digests"))
    monkeypatch.setattr(compose_guard, "compose_up",
                        lambda *a, **kw: asked["up"].append(kw))
    monkeypatch.setattr(compose_guard.up_steps, "recreate_without_image", lambda *a: None)
    monkeypatch.setattr(compose_guard.chown_hold, "after_start", lambda *a: None)
    monkeypatch.setattr(compose_guard.up_steps, "clear_copy_stop", lambda *a: None)
    monkeypatch.setattr(compose_guard.up_steps, "sweep_live_scripts", lambda *a: None)
    asked["check"] = check
    return asked


@pytest.mark.parametrize("kwargs, switching", [
    ({}, False),
    # resume recreating stale containers: `deploying`, but not a switch.
    ({"deploying": True, "force_recreate": True}, False),
    ({"deploying": True, "switching": True}, True),
    ({"txn": "01TXN"}, True)],
    ids=["restart", "resume-recreating-stale", "deploy", "install-resume"])
def test_a_production_start_checks_the_digests_as_the_pins(
        paths, guarded, kwargs, switching) -> None:
    compose_up_checked(paths, P, component="test", compose_files=FILES, **kwargs)
    overlay = paths.project_compose_override(P)
    assert guarded["digests"] == [(P, overlay, {"db"}, switching)]
    assert guarded["digests"] == guarded["pins"]


def test_only_a_release_switch_says_it_switches() -> None:
    """`switching` is passed by the deploy's start (deploy, promote and
    rollback install through it) and by nothing else: resume recreating
    stale containers passes only `deploying`, and gets both checks."""
    passed = {(rel, fn) for (rel, fn), calls in _starts().items() for call in calls
              if any(kw.arg == "switching" for kw in call.keywords)}
    assert passed == {("commands/deploy.py", "_start")}
    resume = [kw.arg for call in _starts()[("commands/resume_cmd.py", "resume_locked")]
              if _called_name(call) == "compose_up_checked" for kw in call.keywords]
    assert "deploying" in resume and "switching" not in resume


def _called_name(call: ast.Call) -> str | None:
    f = call.func
    return f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)


def test_staging_is_not_checked(paths, guarded) -> None:
    compose_up_checked(paths, P, component="test", staging=True)
    assert guarded["digests"] == [] and guarded["up"]


def test_a_digest_problem_refuses_before_compose_runs(paths, guarded, monkeypatch) -> None:
    monkeypatch.setattr(compose_guard, "digest_identity_problem",
                        guarded["check"]("digests", "the overlay runs a tag"))
    with pytest.raises(ComposeRefused, match="the overlay runs a tag"):
        compose_up_checked(paths, P, component="test", compose_files=FILES)
    assert guarded["up"] == []
