# SPDX-License-Identifier: Apache-2.0
"""A project whose manifest is at the top of its repository (the default
target) is staged, proved apart from staging (D8) and judged for a deploy
window from exactly the files production runs, as before nested targets
existed: a frozen copy is copied, a link into repo/ is kept as that link,
whatever file it names. Only a nested target's slot links to the target's
files (test_git_slot_materialise)."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import release as release_mod
from boxmunge.commands import deploy_window_git
from boxmunge.commands.git_deploy import prove_disjoint_git
from boxmunge.git_slot import materialise
from boxmunge.git_target import GitTarget, record_target
from tests.git_helpers import git, origin_with

FROZEN = "services: {frozen: {}}\n"


@pytest.fixture
def project(paths, tmp_path):
    """Production's manifest.yml a frozen copy, its compose.yml a link to
    another file of the checkout than the top-level one."""
    origin, _work = origin_with(tmp_path, {"compose.yml": "services: {}\n",
                                           "other/compose.yml": "services: {other: {}}\n",
                                           "manifest.yml": "project: myapp\n"})
    pdir = paths.project_dir("myapp")
    pdir.mkdir(parents=True)
    git("clone", "-q", str(origin), str(pdir / "repo"), cwd=tmp_path)
    (pdir / "manifest.yml").write_text(FROZEN)
    os.symlink(pdir / "repo" / "other" / "compose.yml", pdir / "compose.yml")
    return pdir, git("rev-parse", "HEAD", cwd=pdir / "repo")


def _as_production(release: Path) -> None:
    assert not os.path.islink(release / "manifest.yml")
    assert (release / "manifest.yml").read_text() == FROZEN
    assert os.readlink(release / "compose.yml") == "repo/other/compose.yml"


def test_stage_takes_productions_files(project, tmp_path) -> None:
    pdir, sha = project
    release = tmp_path / "slot" / "release"
    release.mkdir(parents=True)
    materialise(pdir, sha, release, GitTarget())
    _as_production(release)


def test_the_window_checkout_takes_productions_files(paths, project, tmp_path,
                                                     monkeypatch) -> None:
    _pdir, sha = project
    monkeypatch.setattr(deploy_window_git, "BUNDLE_SCRATCH", tmp_path)
    with deploy_window_git.commit_tree(paths, "myapp", sha) as tree:
        _as_production(tree)


def test_the_isolation_proof_takes_productions_files(paths, project) -> None:
    _pdir, sha = project
    seen: list[bool] = []

    def prove(paths, project_name, release):
        _as_production(release)
        seen.append(True)

    with patch("boxmunge.commands.git_deploy.has_slot", return_value=True), \
            patch("boxmunge.commands.git_deploy._prove", prove):
        assert prove_disjoint_git("myapp", paths, sha, advice="") is True
    assert seen == [True]


@pytest.mark.parametrize("link", ["repo/other/compose.yml", "repo/deploy/uat/compose.yml"])
def test_a_default_slots_other_link_is_passed_on_not_read_from_the_clone(
        paths, link) -> None:
    """Only repo/compose.yml, or the recorded nested target's link, is read
    from the clone; any other link is passed on, for data_dirs to refuse."""
    slot = paths.project_dir("myapp") / ".releases" / "staged" / "release"
    (slot / "repo" / "deploy" / "uat").mkdir(parents=True)
    (slot / "repo" / "other").mkdir()
    os.symlink(link, slot / "compose.yml")
    assert release_mod._staged_compose(paths.project_dir("myapp")) == slot / "compose.yml"
    record_target(paths, "myapp", GitTarget("deploy/uat/manifest.yml"))
    expected = (slot / "repo" / "deploy" / "uat" / "compose.yml"
                if "deploy/uat" in link else slot / "compose.yml")
    (slot / "repo" / "deploy" / "uat" / "compose.yml").write_text("services: {}\n")
    assert release_mod._staged_compose(paths.project_dir("myapp")) == expected
