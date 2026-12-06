# SPDX-License-Identifier: Apache-2.0
"""Where a git project's manifest path shows: project.get, status, project-list,
and the NOTE for a project.env committed in the target's folder."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from boxmunge.api.actions.project import PROJECT_VIEW, _project_get
from boxmunge.api.schema import validate
from boxmunge.commands.project_cmd import cmd_project_list
from boxmunge.commands.status import run_status
from boxmunge.git_target import GitTarget, project_env_note, record_target
from boxmunge.project_registry import add_project
from boxmunge.state import StateError, write_state
from tests.git_helpers import git
from tests.host_config_helpers import write_host_config
from tests.stage_helpers import prod_and_stage
from tests.test_git_target import _commit, _nested, _repo

NESTED = "deploy/uat/manifest.yml"


class _Ctx:
    def __init__(self, paths):
        self.paths = paths


def _get(paths) -> dict:
    view = _project_get({"project": "myapp"}, _Ctx(paths))
    assert validate(PROJECT_VIEW, view) == []
    return view


# -- project.get ------------------------------------------------------------

def test_project_get_has_no_manifest_path_for_a_bundle_project(paths) -> None:
    prod_and_stage(paths)
    assert _get(paths)["git_manifest"] is None


def test_project_get_shows_the_default_path_of_a_git_project(paths) -> None:
    prod_and_stage(paths)
    (paths.project_dir("myapp") / "repo").mkdir()
    assert _get(paths)["git_manifest"] == "manifest.yml"


def test_project_get_shows_a_recorded_path(paths) -> None:
    prod_and_stage(paths)
    (paths.project_dir("myapp") / "repo").mkdir()
    record_target(paths, "myapp", GitTarget(NESTED))
    assert _get(paths)["git_manifest"] == NESTED


def test_project_get_refuses_a_bad_recorded_path(paths) -> None:
    prod_and_stage(paths)
    (paths.project_dir("myapp") / "repo").mkdir()
    write_state(paths.project_deploy_state("myapp"), {"git_manifest": "../x/manifest.yml"})
    with pytest.raises(StateError, match="git_manifest"):
        _project_get({"project": "myapp"}, _Ctx(paths))


# -- status -----------------------------------------------------------------

def test_status_is_unchanged_for_a_default_project(paths, capsys) -> None:
    prod_and_stage(paths)
    write_host_config(paths)
    assert run_status(paths) == 0
    assert "Git manifests" not in capsys.readouterr().out
    assert run_status(paths, as_json=True) == 0
    assert all("git_manifest" not in row for row in json.loads(capsys.readouterr().out))


def test_status_shows_a_non_default_path(paths, capsys) -> None:
    prod_and_stage(paths)
    write_host_config(paths)
    record_target(paths, "myapp", GitTarget(NESTED))
    assert run_status(paths) == 0
    out = capsys.readouterr().out
    assert f"Git manifests (a path other than manifest.yml):\n  myapp: {NESTED}\n" in out
    assert run_status(paths, as_json=True) == 0
    assert json.loads(capsys.readouterr().out)[0]["git_manifest"] == NESTED


def test_status_shows_the_path_of_a_project_never_deployed(paths, capsys) -> None:
    paths.project_dir("myapp").mkdir(parents=True)
    record_target(paths, "myapp", GitTarget(NESTED))
    assert run_status(paths) == 0
    assert f"  myapp: {NESTED}\n" in capsys.readouterr().out


# -- project-list -----------------------------------------------------------

def _list(paths, capsys) -> str:
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_list([])
    return capsys.readouterr().out


def test_project_list_appends_the_path_of_a_non_default_target_only(paths, capsys) -> None:
    for name in ("alpha", "beta"):
        add_project(name, paths)
    record_target(paths, "beta", GitTarget(NESTED))
    assert _list(paths, capsys) == f"alpha\nbeta (git: {NESTED})\n"


def test_project_list_is_unchanged_without_a_target(paths, capsys) -> None:
    for name in ("alpha", "beta"):
        add_project(name, paths)
    assert _list(paths, capsys) == "alpha\nbeta\n"


def test_project_list_json_is_unchanged(paths, capsys) -> None:
    add_project("alpha", paths)
    record_target(paths, "alpha", GitTarget(NESTED))
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_list(["--json"])
    assert json.loads(capsys.readouterr().out) == {"projects": ["alpha"]}


def test_a_bad_record_does_not_hide_the_other_projects(paths, capsys) -> None:
    for name in ("alpha", "beta", "gamma"):
        add_project(name, paths)
    record_target(paths, "gamma", GitTarget(NESTED))
    write_state(paths.project_deploy_state("alpha"), {"git_manifest": "/abs/manifest.yml"})
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        with pytest.raises(SystemExit) as exc:
            cmd_project_list([])
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == f"alpha\nbeta\ngamma (git: {NESTED})\n"
    assert "ERROR: alpha:" in captured.err and "git_manifest" in captured.err


def test_project_list_json_lists_every_name_even_with_a_bad_record(paths, capsys) -> None:
    """--json is the registry's names only (it reads no records)."""
    add_project("alpha", paths)
    write_state(paths.project_deploy_state("alpha"), {"git_manifest": "/abs/manifest.yml"})
    with patch("boxmunge.commands.project_cmd.BoxPaths", return_value=paths):
        cmd_project_list(["--json"])
    assert json.loads(capsys.readouterr().out) == {"projects": ["alpha"]}


# -- the project.env NOTE ---------------------------------------------------

def test_a_note_names_a_project_env_committed_in_the_targets_folder(tmp_path) -> None:
    repo, sha = _nested(tmp_path, **{"deploy/uat/project.env": "A=1\n"})
    note = project_env_note(repo, sha, GitTarget(NESTED))
    assert note is not None and "deploy/uat/project.env" in note and "does not read" in note


def test_no_note_without_one_in_the_targets_folder(tmp_path) -> None:
    repo, sha = _nested(tmp_path, **{"deploy/prod/project.env": "A=1\n", "project.env": "A=1\n"})
    assert project_env_note(repo, sha, GitTarget(NESTED)) is None


def test_the_default_target_looks_at_the_top_of_the_repository(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"manifest.yml": "x\n", "project.env": "A=1\n"})
    note = project_env_note(repo, sha, GitTarget())
    assert note is not None and "commit has project.env," in note
    assert git("rev-parse", "HEAD", cwd=repo) == sha


def test_deploy_and_stage_print_the_note_and_the_relative_path_warning(tmp_path, capsys) -> None:
    from boxmunge.compose_path_hints import print_commit_notices
    repo, _ = _nested(tmp_path)
    sha = _commit(repo, {"deploy/uat/project.env": "A=1\n", "deploy/uat/conf/app.conf": "x\n",
                         "deploy/uat/compose.yml":
                         "services:\n  web:\n    image: x\n    volumes: ['./conf:/etc/app:ro']\n"})
    print_commit_notices(tmp_path, sha, GitTarget(NESTED))
    out = capsys.readouterr().out
    assert "NOTE: the commit has deploy/uat/project.env" in out
    assert "WARN: compose.yml: './conf' is relative to the project directory" in out
    assert "did you mean './repo/deploy/uat/conf'?" in out


def test_the_default_target_gets_the_note_but_no_path_warning(tmp_path, capsys) -> None:
    from boxmunge.compose_path_hints import print_commit_notices
    repo = _repo(tmp_path)
    sha = _commit(repo, {"project.env": "A=1\n", "conf/a": "x\n",
                         "compose.yml": "services:\n  web:\n    volumes: ['./conf:/c:ro']\n"})
    print_commit_notices(tmp_path, sha, GitTarget())
    out = capsys.readouterr().out
    assert "NOTE: the commit has project.env" in out and "WARN" not in out


def test_a_notice_failure_prints_one_line_and_does_not_stop_the_deploy(tmp_path, capsys,
                                                                       monkeypatch) -> None:
    from boxmunge import git_target
    from boxmunge.compose_path_hints import print_commit_notices
    from boxmunge.git_slot import GitRefError

    def boom(*a, **k):
        raise GitRefError("cannot list x")
    monkeypatch.setattr(git_target, "project_env_note", boom)
    print_commit_notices(tmp_path, "0" * 40, GitTarget())
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "were skipped: cannot list x" in out
