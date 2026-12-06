# SPDX-License-Identifier: Apache-2.0
"""A git project's layout is checked against its recorded target: the links
must name the target's files exactly, and the advice (check, doctor,
upgrade) gives the exact commands for that target. The default target's
advice is byte-for-byte what it has always been."""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge.commands.check import run_check
from boxmunge.commands.upgrade_report import check_upgrade
from boxmunge.git_layout import (
    checkout_advice, layout_problem, relink_advice, unlinked_files, unlinked_projects,
)
from boxmunge.git_target import GitTarget, record_target
from boxmunge.paths import BoxPaths
from boxmunge.state import write_state
from boxmunge.upgrade_exclusions import apply_projects
from tests.test_git_layout import MANIFEST, NAME

UAT = GitTarget("deploy/uat/manifest.yml")
SHA = "a" * 40


@pytest.fixture
def project(paths: BoxPaths) -> Path:
    """A git project of a nested target, laid out as add-git-project leaves
    it: the top-level files are another target's, not this project's."""
    pdir = paths.project_dir(NAME)
    uat = pdir / "repo" / "deploy" / "uat"
    uat.mkdir(parents=True)
    for where in (pdir / "repo", uat):
        (where / "manifest.yml").write_text(yaml.safe_dump(MANIFEST))
        (where / "compose.yml").write_text("services:\n  web:\n    image: nginx:1.25\n")
    for name in ("manifest.yml", "compose.yml"):
        (pdir / name).symlink_to(uat / name)
    record_target(paths, NAME, UAT)
    return pdir


def _relink_to_top(pdir: Path) -> None:
    """The mistake a target's layout is checked for: a link into repo/,
    but to the repository's top-level files."""
    for name in ("manifest.yml", "compose.yml"):
        (pdir / name).unlink()
        (pdir / name).symlink_to(pdir / "repo" / name)


def test_default_advice_is_unchanged(tmp_path: Path) -> None:
    pdir = tmp_path / NAME
    assert relink_advice(pdir, ["manifest.yml"], GitTarget()) == (
        f"{NAME}: source is git, but manifest.yml is not a link into repo/, so deploys "
        f"read a frozen copy instead of the repository. Confirm the repository's file is "
        f"the one to use, then re-link: diff {pdir}/manifest.yml {pdir}/repo/manifest.yml "
        f"&& ln -sfn repo/manifest.yml {pdir}/manifest.yml")


def test_nested_advice_names_the_target_and_its_commands(tmp_path: Path) -> None:
    pdir = tmp_path / NAME
    assert relink_advice(pdir, ["manifest.yml", "compose.yml"], UAT) == (
        f"{NAME}: source is git and its manifest is deploy/uat/manifest.yml in the "
        f"repository (recorded at registration), but manifest.yml, compose.yml are not "
        f"links into repo/deploy/uat/, so deploys do not read that directory's files. "
        f"Confirm the repository's file is the one to use, then re-link: "
        f"diff {pdir}/manifest.yml {pdir}/repo/deploy/uat/manifest.yml && "
        f"ln -sfn repo/deploy/uat/manifest.yml {pdir}/manifest.yml; "
        f"diff {pdir}/compose.yml {pdir}/repo/deploy/uat/compose.yml && "
        f"ln -sfn repo/deploy/uat/compose.yml {pdir}/compose.yml")


def test_the_targets_links_are_intact(paths: BoxPaths, project: Path) -> None:
    assert unlinked_files(project, MANIFEST, UAT) == []
    assert layout_problem(paths, project, MANIFEST) is None
    assert unlinked_projects(paths) == {}


def test_a_link_to_another_targets_file_is_reported_and_its_fix_works(
        paths: BoxPaths, project: Path) -> None:
    """Into repo/ is not enough: the top-level files are not the target's."""
    _relink_to_top(project)
    assert unlinked_files(project, MANIFEST, UAT) == ["manifest.yml", "compose.yml"]
    advice = layout_problem(paths, project, MANIFEST)
    assert advice == relink_advice(project, ["manifest.yml", "compose.yml"], UAT)
    assert unlinked_projects(paths) == {NAME: advice}
    for step in advice.split("re-link: ", 1)[1].split("; "):
        subprocess.run(step.split(" && ")[1], shell=True, check=True, cwd="/")
    assert layout_problem(paths, project, MANIFEST) is None


def test_the_default_target_keeps_any_link_into_repo(paths: BoxPaths, project: Path) -> None:
    """As before nested targets: only a nested target's links must name its
    files exactly, and a default target's missing files are left to the
    reads that need them."""
    record_target(paths, NAME, GitTarget())
    assert unlinked_files(project, MANIFEST, GitTarget()) == []
    (project / "repo" / "deploy" / "uat" / "compose.yml").unlink()
    assert layout_problem(paths, project, MANIFEST) is None


def test_a_nested_one_line_advice_reads_in_the_singular(tmp_path: Path) -> None:
    assert ("but compose.yml is not a link into repo/deploy/uat/, so"
            in relink_advice(tmp_path / NAME, ["compose.yml"], UAT))


def test_advice_commands_quote_their_paths(tmp_path: Path) -> None:
    pdir = tmp_path / "a dir" / NAME
    advice = relink_advice(pdir, ["compose.yml"], UAT)
    assert f"ln -sfn repo/deploy/uat/compose.yml '{pdir}/compose.yml'" in advice
    assert f"diff '{pdir}/compose.yml' '{pdir}/repo/deploy/uat/compose.yml'" in advice
    assert f"git -C '{pdir}/repo' checkout" in checkout_advice(pdir, ["compose.yml"], UAT, SHA)


def test_a_file_gone_from_the_checkout_gives_the_checkout_command(
        paths: BoxPaths, project: Path) -> None:
    write_state(paths.project_deploy_state(NAME),
                {"current_ref": SHA, "git_manifest": UAT.manifest})
    (project / "repo" / "deploy" / "uat" / "compose.yml").unlink()
    assert layout_problem(paths, project, MANIFEST) == (
        f"{NAME}: repo/deploy/uat/compose.yml is missing from the checkout, so deploys "
        f"cannot read the project's files. Restore the checkout as the deploy user (this "
        f"discards any local edits to the repository's tracked files): "
        f"sudo -u deploy git -C {project}/repo checkout -f --detach {SHA}")


def test_doctor_gives_the_checkout_command_for_a_dangling_manifest(
        paths: BoxPaths, project: Path) -> None:
    """The manifest cannot be read to see `source: git`: a link that
    dangles beside a checkout is a git project's."""
    subprocess.run(["rm", "-r", str(project / "repo" / "deploy")], check=True)
    problem = unlinked_projects(paths)[NAME]
    assert "repo/deploy/uat/manifest.yml, repo/deploy/uat/compose.yml are missing" in problem
    assert problem.endswith(f"git -C {project}/repo checkout -f --detach HEAD")


def test_a_bad_recorded_target_is_reported_not_defaulted(
        paths: BoxPaths, project: Path) -> None:
    write_state(paths.project_deploy_state(NAME), {"git_manifest": "../manifest.yml"})
    problem = layout_problem(paths, project, MANIFEST)
    assert problem.startswith(f"{NAME}: cannot check its git layout: ")
    assert str(paths.project_deploy_state(NAME)) in problem


def test_check_and_upgrade_give_the_targets_commands(
        paths: BoxPaths, project: Path, capsys) -> None:
    _relink_to_top(project)
    command = f"ln -sfn repo/deploy/uat/manifest.yml {project}/manifest.yml"
    run_check(NAME, paths)
    assert command in capsys.readouterr().out
    assert any(line.text.startswith("WARNING") and command in line.text
               for line in check_upgrade(paths))
    with patch("boxmunge.project_alerts.notify", return_value=True) as notify:
        assert command in apply_projects(paths)[0].unlinked[NAME]
    assert command in notify.call_args.args[2]


def test_doctor_keeps_its_message_for_a_default_targets_dangling_manifest(
        paths: BoxPaths, project: Path) -> None:
    record_target(paths, NAME, GitTarget())
    subprocess.run(["rm", "-r", str(project / "repo" / "deploy")], check=True)
    assert unlinked_projects(paths)[NAME].startswith("cannot check its git layout: ")
