# SPDX-License-Identifier: Apache-2.0
"""A nested target's manifest.yml and compose.yml links are bound to the
recorded target's files: at intake (production and a staged release) and
where a staged slot's compose.yml is read. A link to another directory's
file is refused. The default target keeps any link into repo/."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from boxmunge.compose_path_hints import relative_path_hints, relative_sources
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.git_target import GitTarget, links_to_target, record_target
from boxmunge.intake import IntakeError, target_links_problem, validate_release_tree
from boxmunge.release import project_data_dirs
from tests.stage_helpers import nest_slot, prod_and_stage

UAT = GitTarget("deploy/uat/manifest.yml")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    tree = tmp_path / "foo-uat"
    for d in ("uat", "prod"):
        (tree / "repo" / "deploy" / d).mkdir(parents=True)
        for name in ("manifest.yml", "compose.yml"):
            (tree / "repo" / "deploy" / d / name).write_text("x\n")
    return tree


def _link(tree: Path, name: str, text: str) -> None:
    if os.path.lexists(tree / name):
        os.unlink(tree / name)
    os.symlink(text, tree / name)


@pytest.mark.parametrize("spelling", ["absolute", "repo/deploy/uat/{}"])
def test_the_targets_own_links_pass_as_written(tree, spelling) -> None:
    for name in ("manifest.yml", "compose.yml"):
        text = (str(tree / "repo/deploy/uat" / name) if spelling == "absolute"
                else spelling.format(name))
        _link(tree, name, text)
        assert links_to_target(tree, name, UAT)
    assert target_links_problem(tree, UAT, "foo-uat") is None


@pytest.mark.parametrize("spelling", [
    "./repo/deploy/uat/{}", "repo/deploy/./uat/{}", "repo/deploy/prod/../uat/{}",
    "repo//deploy/uat/{}", "repo/deploy/uat/{}/", "{tree}/repo/deploy/prod/../uat/{}",
])
def test_a_link_needing_normalising_is_refused(tree, spelling) -> None:
    for name in ("manifest.yml", "compose.yml"):
        _link(tree, name, spelling.replace("{tree}", str(tree)).format(name))
        assert not links_to_target(tree, name, UAT)


def test_dot_dot_after_a_linked_directory_is_not_taken_lexically(tree) -> None:
    """repo/deploy/prod a link elsewhere: prod/../uat is not deploy/uat."""
    (tree / "repo" / "other" / "x").mkdir(parents=True)
    (tree / "repo" / "other" / "uat").mkdir()
    (tree / "repo" / "other" / "uat" / "manifest.yml").write_text("other\n")
    for name in ("manifest.yml", "compose.yml"):
        os.unlink(tree / "repo" / "deploy" / "prod" / name)
    os.rmdir(tree / "repo" / "deploy" / "prod")
    os.symlink("../other/x", tree / "repo" / "deploy" / "prod")
    _link(tree, "manifest.yml", "repo/deploy/prod/../uat/manifest.yml")
    assert (tree / "manifest.yml").read_text() == "other\n"   # where a read would go
    assert not links_to_target(tree, "manifest.yml", UAT)


def test_a_link_to_another_directorys_file_is_refused(tree) -> None:
    _link(tree, "manifest.yml", "repo/deploy/uat/manifest.yml")
    _link(tree, "compose.yml", "repo/deploy/prod/compose.yml")
    problem = target_links_problem(tree, UAT, "foo-uat")
    assert problem and f"{tree}/compose.yml is not a link" in problem
    assert "repo/deploy/uat/" in problem and "manifest.yml is" not in problem


def test_a_link_to_a_link_to_the_targets_file_is_not_followed(tree) -> None:
    _link(tree, "manifest.yml", "repo/deploy/uat/manifest.yml")
    _link(tree, "via", "repo/deploy/uat/compose.yml")
    _link(tree, "compose.yml", "via")
    assert not links_to_target(tree, "compose.yml", UAT)


def test_a_regular_file_is_refused_for_a_nested_target(tree) -> None:
    _link(tree, "compose.yml", "repo/deploy/uat/compose.yml")
    (tree / "manifest.yml").write_text("frozen copy\n")
    assert "manifest.yml is not a link" in target_links_problem(tree, UAT, "foo-uat")


def test_the_default_target_keeps_any_link_and_a_regular_file(tree) -> None:
    _link(tree, "compose.yml", "repo/deploy/prod/compose.yml")
    (tree / "manifest.yml").write_text("frozen copy\n")
    assert target_links_problem(tree, GitTarget(), "foo-uat") is None


def test_a_bundle_tree_is_not_judged(tmp_path) -> None:
    (tmp_path / "manifest.yml").write_text("x\n")
    assert target_links_problem(tmp_path, UAT, "foo-uat") is None


def test_intake_refuses_before_reading_through_the_wrong_link(paths) -> None:
    pdir = paths.project_dir("foo-uat")
    for d in ("uat", "prod"):
        (pdir / "repo" / "deploy" / d).mkdir(parents=True)
        (pdir / "repo" / "deploy" / d / "compose.yml").write_text("services: {}\n")
    (pdir / "repo" / "deploy" / "prod" / "manifest.yml").write_text("project: foo-prod\n")
    os.symlink(pdir / "repo/deploy/prod/manifest.yml", pdir / "manifest.yml")
    os.symlink(pdir / "repo/deploy/uat/compose.yml", pdir / "compose.yml")
    record_target(paths, "foo-uat", UAT)
    with pytest.raises(IntakeError, match=r"manifest\.yml is not a link .* repo/deploy/uat/"):
        validate_release_tree(pdir, "foo-uat", paths, "deploy")


# -- a staged slot's compose.yml (release._staged_compose) --------------------

def test_a_slot_link_to_the_recorded_targets_compose_is_read(paths) -> None:
    pdir = prod_and_stage(paths, staged_files={})
    nest_slot(paths)
    project_data_dirs(pdir)   # reads the clone's deploy/uat/compose.yml


@pytest.mark.parametrize("recorded", ["deploy/prod/manifest.yml", "manifest.yml"])
def test_a_slot_link_to_another_targets_compose_is_not_read(paths, recorded) -> None:
    pdir = prod_and_stage(paths, staged_files={})
    nest_slot(paths)   # links to deploy/uat
    record_target(paths, "myapp", GitTarget(recorded))
    with pytest.raises(ReleaseStateError):
        project_data_dirs(pdir)


# -- compose_path_hints -------------------------------------------------------

COMPOSE = {
    "services": {
        "web": {"build": "./web", "env_file": ["./a.env", {"path": "./b.env"}],
                "volumes": ["./conf:/etc/app:ro", "named:/data", "/abs:/x",
                            {"type": "bind", "source": "./long", "target": "/l"},
                            {"type": "volume", "source": "./not-a-bind", "target": "/v"}]},
        "api": {"build": {"context": "./repo/api"}, "env_file": "./a.env"},
        "bare": {"build": "worker", "env_file": "c.env", "volumes": ["cache:/c", "./x"]},
        "remote": {"build": "https://example.com/r.git#main", "env_file": "${ENV}/d.env"},
    },
    "secrets": {"s": {"file": "./secret.txt"}},
    "configs": {"c": {"file": "../outside"}},
}


def test_relative_sources_are_every_literal_relative_path_once() -> None:
    assert relative_sources(COMPOSE) == [
        "./web", "./a.env", "./b.env", "./repo/api", "worker", "c.env", "./secret.txt",
        "../outside", "./conf", "./long", "./x"]


def test_a_path_only_the_targets_directory_has_gets_a_hint(tmp_path) -> None:
    pdir = tmp_path / "foo-uat"
    (pdir / "repo" / "deploy" / "uat" / "conf").mkdir(parents=True)
    (pdir / "repo" / "deploy" / "uat" / "web").mkdir()
    (pdir / "web").mkdir()                       # present in the project dir: fine
    (pdir / "repo" / "api").mkdir()
    (pdir / "repo" / "deploy" / "uat" / "c.env").write_text("A=1\n")
    hints = relative_path_hints(pdir, COMPOSE, UAT)
    assert hints == [f"compose.yml: 'c.env' is relative to the project directory "
                     f"({pdir}/c.env), not to deploy/uat/; did you mean "
                     f"'./repo/deploy/uat/c.env'?",
                     f"compose.yml: './conf' is relative to the project directory "
                     f"({pdir}/conf), not to deploy/uat/; did you mean "
                     f"'./repo/deploy/uat/conf'?"]
    assert relative_path_hints(pdir, COMPOSE, GitTarget()) == []
