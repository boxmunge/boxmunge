# SPDX-License-Identifier: Apache-2.0
"""add-git-project --manifest: a project whose manifest is in a
subdirectory of its repository (git_target), registered from a real local
repository with two targets (deploy/uat and deploy/prod)."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge.commands import add_git_project_cmd
from boxmunge.commands.add_git_project_cmd import cmd_add_git_project, run_add_git_project
from boxmunge.git_target import GitTarget, recorded_target
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import load_registered_projects, unfinished_removals
from boxmunge.state import read_state, write_state
from tests.git_helpers import commit, git, origin_with

UAT_ID, PROD_ID = "01TESTULID0000000000000001", "01TESTULID0000000000000002"
UAT = "deploy/uat/manifest.yml"


def _manifest(project: str, ulid: str) -> str:
    return (f"id: {ulid}\nproject: {project}\nsource: git\nref: main\n"
            f"repo: git@example.com:o/r.git\nhosts:\n  - {project}.example.com\n"
            f"services:\n  web:\n    port: 8080\n    routes:\n      - path: /\n")


COMPOSE = "services:\n  web:\n    image: nginx\n    volumes: ['./conf:/etc/app:ro']\n"


@pytest.fixture
def origin(tmp_path: Path) -> tuple[str, Path]:
    repo, work = origin_with(tmp_path, {
        UAT: _manifest("foo-uat", UAT_ID),
        "deploy/uat/compose.yml": COMPOSE,
        "deploy/uat/conf/app.conf": "x\n",
        "deploy/uat/project.env": "A=1\n",
        "deploy/prod/manifest.yml": _manifest("foo-prod", PROD_ID),
        "deploy/prod/compose.yml": COMPOSE,
    })
    return str(repo), work


@pytest.fixture(autouse=True)
def _no_compose_resolution():
    """check_release_compose runs `docker compose config`; registration only
    warns about it, which its own test pins."""
    with patch("boxmunge.intake.check_release_compose") as check:
        yield check


def _add(paths: BoxPaths, url: str, manifest: str = UAT, name: str = "foo-uat") -> int:
    return run_add_git_project(name, url, paths, ref="main", manifest=manifest)


def test_a_nested_target_is_linked_recorded_and_registered(paths, origin, capsys) -> None:
    assert _add(paths, origin[0]) == 0
    pdir = paths.project_dir("foo-uat")
    for name in ("manifest.yml", "compose.yml"):
        assert os.readlink(pdir / name) == str(pdir / "repo" / "deploy" / "uat" / name)
    assert read_state(paths.project_deploy_state("foo-uat"))["git_manifest"] == UAT
    assert recorded_target(paths, "foo-uat") == GitTarget(UAT)
    assert load_registered_projects(paths) == {"foo-uat"}
    out = capsys.readouterr().out
    assert f"created from {origin[0]} (manifest {UAT})" in out
    assert "deploy/uat/project.env, which boxmunge does not read" in out
    assert "did you mean './repo/deploy/uat/conf'?" in out


def test_the_nested_compose_is_checked_with_the_target_recorded(
        paths, origin, _no_compose_resolution, capsys) -> None:
    from boxmunge.compose_validate import ComposeSecurityError
    seen = []
    _no_compose_resolution.side_effect = lambda tree, name, p, m: (
        seen.append(recorded_target(p, name)), _raise(ComposeSecurityError("bad mount")))
    assert _add(paths, origin[0]) == 0   # a warning: the first deploy refuses
    assert seen == [GitTarget(UAT)]
    assert "WARN: bad mount. prod-deploy refuses" in capsys.readouterr().out


def test_the_nested_compose_is_checked_after_the_enrolment(paths, origin, _no_compose_resolution, monkeypatch) -> None:
    steps = []
    monkeypatch.setattr("boxmunge.consent_snapshot_client.enrol", lambda *a: steps.append("enrolled") or True)
    _no_compose_resolution.side_effect = lambda *a: steps.append("checked")
    assert _add(paths, origin[0]) == 0
    assert steps == ["enrolled", "checked"]


def test_a_project_that_is_not_enrolled_is_still_finished(paths, origin, monkeypatch, capsys) -> None:
    monkeypatch.setattr("boxmunge.consent_snapshot_client.enrol", lambda *a: False)
    assert _add(paths, origin[0]) == 1
    out = capsys.readouterr().out
    assert "Run 'prod-deploy foo-uat'" in out and "did you mean" in out
    assert load_registered_projects(paths) == {"foo-uat"}


def _raise(e: Exception) -> None:
    raise e


def test_the_record_is_written_once_the_project_dir_exists(paths, origin) -> None:
    real = add_git_project_cmd.record_target

    def record(p, name, target):
        pdir = p.project_dir(name)
        assert (pdir / "repo").is_dir() and os.path.islink(pdir / "manifest.yml")
        real(p, name, target)
    with patch.object(add_git_project_cmd, "record_target", record):
        assert _add(paths, origin[0]) == 0
    assert unfinished_removals({"foo-uat"}, paths) == []


@pytest.mark.parametrize("manifest, why", [
    ("/deploy/uat/manifest.yml", "is absolute"),
    ("deploy/../uat/manifest.yml", "'..' component"),
    ("deploy/u at/manifest.yml", "a character other than ASCII letters"),
    ("deploy//manifest.yml", "empty component"),
    ("deploy/uat/compose.yml", "does not end in /manifest.yml"),
    ("a/b/c/d/e/f/g/h/manifest.yml", "more than 8 components"),
    ("deploy./manifest.yml", "ends with '.'"),
])
def test_a_bad_path_is_refused_before_the_clone(paths, manifest, why, capsys) -> None:
    with patch.object(add_git_project_cmd, "clone") as clone:
        assert _add(paths, "git@example.com:o/r.git", manifest) == 1
    clone.assert_not_called()
    assert why in capsys.readouterr().err
    assert not paths.project_dir("foo-uat").exists()


def _refused_then_corrected(paths, url, manifest, message, capsys) -> None:
    assert _add(paths, url, manifest) == 1
    err = capsys.readouterr().err
    assert message in err and "Removed the clone" in err
    assert not paths.project_dir("foo-uat").exists()
    assert not os.path.lexists(paths.project_deploy_state("foo-uat"))
    assert load_registered_projects(paths) == set()
    assert _add(paths, url) == 0


def test_a_missing_path_is_refused_and_the_corrected_run_works(paths, origin, capsys) -> None:
    _refused_then_corrected(paths, origin[0], "deploy/qa/manifest.yml",
                            "deploy/qa is not in commit", capsys)


def test_another_targets_manifest_names_both_projects(paths, origin, capsys) -> None:
    sha = git("rev-parse", "HEAD", cwd=origin[1])
    _refused_then_corrected(
        paths, origin[0], "deploy/prod/manifest.yml",
        f"deploy/prod/manifest.yml at {sha} is project 'foo-prod', not 'foo-uat'", capsys)


@pytest.mark.parametrize("link, points_to, manifest", [
    ("deploy/link", "uat", "deploy/link/manifest.yml"),                 # a directory
    ("deploy/qa/manifest.yml", "../uat/manifest.yml", "deploy/qa/manifest.yml"),  # the file
])
def test_a_symbolic_link_at_any_component_is_refused(paths, origin, link, points_to,
                                                     manifest, capsys) -> None:
    work = origin[1]
    (work / link).parent.mkdir(parents=True, exist_ok=True)
    os.symlink(points_to, work / link)
    commit(work, {"deploy/qa/compose.yml": COMPOSE}, "links")
    _refused_then_corrected(paths, origin[0], manifest, f"{link} at", capsys)


def test_the_link_refusal_says_what_the_component_is(paths, origin, capsys) -> None:
    os.symlink("uat", origin[1] / "deploy" / "link")
    commit(origin[1], {}, "link")
    assert _add(paths, origin[0], "deploy/link/manifest.yml") == 1
    assert "deploy/link at" in (err := capsys.readouterr().err) and "a symbolic link" in err


def test_an_id_clash_names_the_manifest_and_both_ids(paths, origin, capsys) -> None:
    write_state(paths.project_deploy_state("foo-uat"), {"project_id": PROD_ID})
    assert _add(paths, origin[0]) == 1
    err = capsys.readouterr().err
    assert f"{UAT} at " in err and f"({PROD_ID}) than the manifest's ({UAT_ID})" in err
    assert not paths.project_dir("foo-uat").exists()


def test_a_refusal_in_an_existing_project_dir_removes_only_the_clone(
        paths, origin, capsys) -> None:
    pdir = paths.project_dir("foo-uat")
    pdir.mkdir(parents=True)
    (pdir / "keep").write_text("operator's\n")
    assert _add(paths, origin[0], "deploy/qa/manifest.yml") == 1
    assert sorted(os.listdir(pdir)) == ["keep"]


def test_the_default_target_is_unchanged(paths, tmp_path, _no_compose_resolution,
                                         capsys) -> None:
    url, _ = origin_with(tmp_path, {
        "manifest.yml": _manifest("foo-uat", UAT_ID), "compose.yml": COMPOSE,
        "project.env.example": "A=\n"})
    assert run_add_git_project("foo-uat", str(url), paths, ref="main") == 0
    pdir = paths.project_dir("foo-uat")
    for name in ("manifest.yml", "compose.yml"):
        assert os.readlink(pdir / name) == str(pdir / "repo" / name)
    assert "git_manifest" not in read_state(paths.project_deploy_state("foo-uat"))
    out = capsys.readouterr().out
    assert f"Project 'foo-uat' created from {url}.\n" in out
    assert "NOTE: the repository has a project.env.example, which boxmunge does not copy" in out
    assert "did you mean" not in out and "does not read" not in out
    _no_compose_resolution.assert_not_called()   # registration never checked compose


def test_a_default_repo_without_a_manifest_is_refused_and_cleaned_up(
        paths, tmp_path, capsys) -> None:
    url, _ = origin_with(tmp_path, {"README": "x\n"})
    assert run_add_git_project("foo-uat", str(url), paths) == 1
    assert "manifest.yml is not in commit" in capsys.readouterr().err
    assert not paths.project_dir("foo-uat").exists()


def test_the_cli_passes_the_manifest_path() -> None:
    with patch.object(add_git_project_cmd, "run_add_git_project", return_value=0) as run, \
            pytest.raises(SystemExit):
        cmd_add_git_project(["foo-uat", "u", "--ref", "main", "--manifest", UAT])
    assert run.call_args.kwargs == {"ref": "main", "manifest": UAT}
    with patch.object(add_git_project_cmd, "run_add_git_project", return_value=0) as run, \
            pytest.raises(SystemExit):
        cmd_add_git_project(["foo-uat", "u"])
    assert run.call_args.kwargs["manifest"] == "manifest.yml"


def test_an_empty_manifest_option_is_refused_not_read_as_the_default(paths, capsys) -> None:
    with patch("boxmunge.paths.BoxPaths", lambda: paths), \
            patch.object(add_git_project_cmd, "clone") as clone, \
            pytest.raises(SystemExit) as exc:
        cmd_add_git_project(["foo-uat", "u", "--manifest", ""])
    assert exc.value.code == 1
    clone.assert_not_called()
    assert "manifest path '' is empty" in capsys.readouterr().err


@pytest.mark.parametrize("where", ["record_target", "symlink_nofollow", "_checked_manifest"])
@pytest.mark.parametrize("raised", [KeyboardInterrupt, OSError])
def test_an_interrupt_or_error_before_the_record_removes_what_was_made(
        paths, origin, where, raised, capsys) -> None:
    def stop(*_a, **_k):
        raise raised("stopped")
    with patch.object(add_git_project_cmd, where, stop), pytest.raises(raised):
        _add(paths, origin[0])
    err = capsys.readouterr().err
    assert "removed what this run made" in err and "project-add" not in err
    assert not paths.project_dir("foo-uat").exists()
    assert not os.path.lexists(paths.project_deploy_state("foo-uat"))
    assert _add(paths, origin[0]) == 0   # and the command runs again


def test_an_interrupt_in_an_existing_project_dir_removes_only_this_runs_entries(
        paths, origin) -> None:
    pdir = paths.project_dir("foo-uat")
    (pdir / "data").mkdir(parents=True)
    (pdir / "data" / "kept").write_text("x\n")
    with patch.object(add_git_project_cmd, "record_target", side_effect=KeyboardInterrupt), \
            pytest.raises(KeyboardInterrupt):
        _add(paths, origin[0])
    assert sorted(os.listdir(pdir)) == ["data"] and (pdir / "data" / "kept").exists()


def test_a_failed_clone_leaves_no_project_dir(paths, tmp_path) -> None:
    assert _add(paths, str(tmp_path / "nowhere")) == 1
    assert not os.path.lexists(paths.project_dir("foo-uat"))


def test_a_failed_cleanup_reports_what_remains_and_keeps_the_interrupt(
        paths, origin, capsys) -> None:
    def no_removal(path):
        raise OSError("read-only file system")
    with patch.object(add_git_project_cmd, "record_target", side_effect=KeyboardInterrupt), \
            patch.object(add_git_project_cmd, "remove_nofollow", no_removal), \
            pytest.raises(KeyboardInterrupt):
        _add(paths, origin[0])
    err = capsys.readouterr().err
    assert "could not remove what this run made (read-only file system)" in err
    assert str(paths.project_dir("foo-uat")) in err


def test_an_interrupt_once_the_target_is_recorded_keeps_the_project(paths, origin) -> None:
    real = add_git_project_cmd.record_target

    def record_then_stop(p, name, target):
        real(p, name, target)
        raise KeyboardInterrupt
    with patch.object(add_git_project_cmd, "record_target", record_then_stop), \
            pytest.raises(KeyboardInterrupt):
        _add(paths, origin[0])
    assert (paths.project_dir("foo-uat") / "repo").is_dir()
    assert unfinished_removals({"foo-uat"}, paths) == []
