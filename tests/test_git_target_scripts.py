# SPDX-License-Identifier: Apache-2.0
"""A nested git target's boxmunge-scripts/: installed from the manifest's
directory of the checkout, never from the top of the repository, and never
through a link at any component (commit_scripts, intake.scripts_problems).
The project state is made directly: no command records a nested target yet."""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from boxmunge import commit_scripts
from boxmunge.commands.deploy import run_deploy
from boxmunge.commit_scripts import install_commit_scripts
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.git_slot import materialise
from boxmunge.git_target import GitTarget, record_target
from boxmunge.intake import scripts_problems
from boxmunge.project_registry import add_project
from boxmunge.release import project_data_dirs
from boxmunge.staged_release import SLOT, release_dir
from tests.git_helpers import commit, git, origin_with
from tests.git_project_helpers import git_manifest
from tests.stage_helpers import staging_docker_off

UAT = GitTarget("deploy/uat/manifest.yml")
NESTED = "repo/deploy/uat/boxmunge-scripts"
SMOKE = {"services": {"web": {"smoke": "smoke.sh"}}}


@pytest.fixture
def tree(tmp_path):
    tree = tmp_path / "project"
    for where, text in (("repo/boxmunge-scripts", "top\n"), (NESTED, "nested\n")):
        (tree / where).mkdir(parents=True)
        (tree / where / "smoke.sh").write_text(text)
    return tree


def _swap_for_link(path, tmp_path):
    """`path` moved aside and replaced by a link to the moved copy."""
    moved = tmp_path / "moved"
    os.rename(path, moved)
    os.symlink(moved, path)


# -- install_commit_scripts ----------------------------------------------------

def test_a_nested_target_installs_its_own_directorys_scripts(tree) -> None:
    install_commit_scripts(tree, UAT)
    assert (tree / "boxmunge-scripts" / "smoke.sh").read_text() == "nested\n"


def test_the_default_target_still_installs_the_top_levels(tree) -> None:
    install_commit_scripts(tree, GitTarget())
    assert (tree / "boxmunge-scripts" / "smoke.sh").read_text() == "top\n"


def test_a_link_on_the_way_to_the_target_is_refused_naming_it(tree, tmp_path) -> None:
    _swap_for_link(tree / "repo" / "deploy", tmp_path)
    with pytest.raises(ReleaseStateError, match="repo/deploy is a symbolic link"):
        install_commit_scripts(tree, UAT)
    assert not os.path.lexists(tree / "boxmunge-scripts")


def test_a_linked_scripts_directory_is_refused(tree, tmp_path) -> None:
    _swap_for_link(tree / NESTED, tmp_path)
    with pytest.raises(ReleaseStateError, match="symbolic link.*in deploy/uat/ of the"):
        install_commit_scripts(tree, UAT)
    assert not os.path.lexists(tree / "boxmunge-scripts")


def test_a_link_swapped_in_after_the_check_is_never_followed(tree, tmp_path,
                                                             monkeypatch) -> None:
    secret = tmp_path / "secret"
    (secret / "uat" / "boxmunge-scripts").mkdir(parents=True)
    (secret / "uat" / "boxmunge-scripts" / "shadow").write_text("x\n")
    real = commit_scripts.script_links

    def swap(scripts):
        found = real(scripts)
        os.rename(tree / "repo" / "deploy", tmp_path / "moved")
        os.symlink(secret, tree / "repo" / "deploy")
        return found
    monkeypatch.setattr(commit_scripts, "script_links", swap)
    with pytest.raises(OSError):
        install_commit_scripts(tree, UAT)
    assert not os.path.lexists(tree / "boxmunge-scripts" / "shadow")


def test_a_commit_without_nested_scripts_keeps_the_installed_ones(tree, capsys) -> None:
    (tree / NESTED / "smoke.sh").unlink()
    os.rmdir(tree / NESTED)
    (tree / "boxmunge-scripts").mkdir()
    install_commit_scripts(tree, UAT)
    assert "carries no deploy/uat/boxmunge-scripts/" in capsys.readouterr().out
    assert list((tree / "boxmunge-scripts").iterdir()) == []


# -- scripts_problems ----------------------------------------------------------

def test_a_smoke_script_is_looked_for_in_the_targets_directory(tree) -> None:
    assert scripts_problems(tree, SMOKE, UAT) == []
    (tree / NESTED / "smoke.sh").unlink()
    problems = scripts_problems(tree, SMOKE, UAT)
    assert len(problems) == 1
    assert "no deploy/uat/boxmunge-scripts/smoke.sh as a regular file" in problems[0]


def test_scripts_at_the_top_do_not_stand_in_for_a_nested_targets(tree) -> None:
    (tree / NESTED / "smoke.sh").unlink()
    os.rmdir(tree / NESTED)
    problems = scripts_problems(tree, SMOKE, UAT)
    assert "the commit has no deploy/uat/boxmunge-scripts/" in problems[0]


def test_a_link_on_the_way_is_a_problem(tree, tmp_path) -> None:
    _swap_for_link(tree / "repo" / "deploy" / "uat", tmp_path)
    problems = scripts_problems(tree, SMOKE, UAT)
    assert problems and "repo/deploy/uat is a symbolic link" in problems[0]


@pytest.mark.parametrize("target", [UAT, GitTarget()], ids=["nested", "default"])
def test_a_linked_repo_is_refused(tree, tmp_path, target) -> None:
    _swap_for_link(tree / "repo", tmp_path)
    assert "repo is a symbolic link" in scripts_problems(tree, SMOKE, target)[0]
    with pytest.raises(ReleaseStateError, match="repo is a symbolic link"):
        install_commit_scripts(tree, target)
    assert not os.path.lexists(tree / "boxmunge-scripts")


def test_a_link_inside_the_nested_scripts_is_a_problem(tree, tmp_path) -> None:
    (tree / NESTED / "smoke.sh").unlink()
    os.symlink(tmp_path / "elsewhere.sh", tree / NESTED / "smoke.sh")
    problems = scripts_problems(tree, SMOKE, UAT)
    assert problems and "symbolic link" in problems[0]


def test_a_pre_deploy_script_outside_the_scripts_names_the_nested_directory(tree) -> None:
    problems = scripts_problems(tree, {"deploy": {"pre_deploy": "./ops/x.sh"}}, UAT)
    assert "only deploy/uat/boxmunge-scripts/ is put there (as boxmunge-scripts/)" \
        in problems[0]


# -- a deploy ------------------------------------------------------------------

HOOK = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"


def _nested_project(paths, tmp_path, compose: str = "services:\n  web:\n    image: nginx\n"):
    """myapp registered from deploy/uat/ of its repository, as a nested
    registration would leave it; returns (project dir, HEAD)."""
    origin, work = origin_with(tmp_path, {"README": "x\n"})
    sha = commit(work, {"deploy/uat/manifest.yml": git_manifest(origin, extra=HOOK),
                        "deploy/uat/compose.yml": compose,
                        "deploy/uat/boxmunge-scripts/migrate.sh": "#!/bin/sh\necho uat\n",
                        "boxmunge-scripts/migrate.sh": "#!/bin/sh\necho top\n"}, "nested")
    add_project("myapp", paths)
    pdir = paths.project_dir("myapp")
    pdir.mkdir(parents=True)
    git("clone", "-q", str(origin), str(pdir / "repo"), cwd=tmp_path)
    for name in ("compose.yml", "manifest.yml"):
        os.symlink(pdir / "repo" / "deploy" / "uat" / name, pdir / name)
    record_target(paths, "myapp", UAT)
    return pdir, sha


def test_a_staged_nested_release_is_classified_through_its_clone(paths, tmp_path) -> None:
    """The slot's compose.yml links to repo/deploy/uat/compose.yml in its
    clone: production's data-dir classification reads it from there."""
    pdir, sha = _nested_project(paths, tmp_path, compose=(
        "services:\n  web:\n    image: nginx\n    volumes:\n      - ./uploads:/u\n"))
    release = release_dir(pdir / ".releases" / SLOT)
    release.mkdir(parents=True)
    materialise(pdir, sha, release, target=UAT)
    assert os.readlink(release / "compose.yml") == "repo/deploy/uat/compose.yml"
    assert "uploads" in project_data_dirs(pdir).staged


def test_a_deploy_of_a_nested_target_runs_its_directorys_scripts(paths, tmp_path) -> None:
    pdir, _sha = _nested_project(paths, tmp_path)
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy.run_pre_deploy_hook", return_value=0):
        assert run_deploy("myapp", paths) == 0
    assert (pdir / "boxmunge-scripts" / "migrate.sh").read_text() == "#!/bin/sh\necho uat\n"
