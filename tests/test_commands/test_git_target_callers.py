# SPDX-License-Identifier: Apache-2.0
"""Every command that reads a git project's files from a commit reads the
recorded target (git_target): a record it cannot trust refuses the command
before anything changes, and a commit without the target's files is
refused naming the path, the commit and the ref."""
from __future__ import annotations

import pytest

from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.git_target import STATE_KEY
from boxmunge.manifest import ManifestError
from boxmunge.release_txn import load_txn
from boxmunge.staged_release import load_slot
from boxmunge.state import read_state, write_state
from tests.git_helpers import commit, git
from tests.git_project_helpers import git_project
from tests.stage_helpers import staging_docker_off

BAD = "../manifest.yml"


def _record(paths, value: str) -> None:
    path = paths.project_deploy_state("myapp")
    state = read_state(path)
    state[STATE_KEY] = value
    write_state(path, state)


def _head(pdir) -> str:
    return git("rev-parse", "HEAD", cwd=pdir / "repo")


def test_deploy_refuses_a_bad_record_before_changing_anything(paths, tmp_path,
                                                             capsys) -> None:
    pdir, work = git_project(paths, tmp_path)
    head = _head(pdir)
    commit(work, {"VERSION": "B\n"}, "B")
    _record(paths, BAD)
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 1
    err = capsys.readouterr().err
    assert STATE_KEY in err and str(paths.project_deploy_state("myapp")) in err
    assert _head(pdir) == head and load_txn(paths, "myapp") is None


def test_stage_refuses_a_bad_record(paths, tmp_path, capsys) -> None:
    pdir, work = git_project(paths, tmp_path)
    commit(work, {"VERSION": "B\n"}, "B")
    _record(paths, BAD)
    with staging_docker_off():
        assert run_stage("myapp", paths) == 1
    err = capsys.readouterr().err
    assert STATE_KEY in err and "Nothing was changed" in err
    assert load_slot(paths, "myapp") is None


def test_promote_refuses_a_bad_record(paths, tmp_path, capsys) -> None:
    pdir, work = git_project(paths, tmp_path)
    head = _head(pdir)
    commit(work, {"VERSION": "B\n"}, "B")
    with staging_docker_off():
        assert run_stage("myapp", paths) == 0
        _record(paths, BAD)
        capsys.readouterr()
        assert run_promote("myapp", paths) == 1
    assert STATE_KEY in capsys.readouterr().err
    assert _head(pdir) == head and load_txn(paths, "myapp") is None


def test_rollback_refuses_a_bad_record(paths, tmp_path, capsys) -> None:
    pdir, work = git_project(paths, tmp_path)
    commit(work, {"VERSION": "B\n"}, "B")
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 0
        head = _head(pdir)
        _record(paths, BAD)
        capsys.readouterr()
        assert run_rollback("myapp", paths, yes=True) == 1
    assert STATE_KEY in capsys.readouterr().err
    assert _head(pdir) == head and load_txn(paths, "myapp") is None


def test_backup_source_of_an_open_git_install_refuses_a_bad_record(paths, tmp_path) -> None:
    from boxmunge.backup_source import backup_source
    from tests.txn_helpers import crash_at
    pdir, work = git_project(paths, tmp_path)
    commit(work, {"VERSION": "B\n"}, "B")
    with staging_docker_off():
        assert crash_at("txn.installed", lambda: run_deploy("myapp", paths)) == 137
    _record(paths, BAD)
    with pytest.raises(ManifestError, match=STATE_KEY):
        backup_source(paths, "myapp")


def test_a_deploy_keeps_the_recorded_target(paths, tmp_path) -> None:
    """record_deploy merges into the deploy record: the target survives."""
    _pdir, work = git_project(paths, tmp_path)
    _record(paths, "manifest.yml")
    commit(work, {"VERSION": "B\n"}, "B")
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 0
    assert read_state(paths.project_deploy_state("myapp"))[STATE_KEY] == "manifest.yml"


@pytest.mark.parametrize("command", ["deploy", "stage"])
def test_a_commit_without_the_recorded_path_is_refused_naming_it(paths, tmp_path, capsys,
                                                                 command) -> None:
    """A nested target's files must be in the commit: no fallback to the
    top-level manifest, and production is not touched."""
    pdir, work = git_project(paths, tmp_path)
    head = _head(pdir)
    sha = commit(work, {"VERSION": "B\n"}, "B")
    _record(paths, "deploy/uat/manifest.yml")
    with staging_docker_off():
        run = run_deploy if command == "deploy" else run_stage
        assert run("myapp", paths) == 1
    err = capsys.readouterr().err
    assert (f"deploy is not in commit {sha} (main). This project reads its manifest from "
            f"deploy/uat/manifest.yml (recorded at registration)") in err
    assert _head(pdir) == head and load_txn(paths, "myapp") is None
    assert load_slot(paths, "myapp") is None
