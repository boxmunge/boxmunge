# SPDX-License-Identifier: Apache-2.0
"""The deploy window after a hook ran, and the files a git checkout keeps
in a directory the replaced release mounted read-write
(commands/deploy_window, commands/deploy_window_git)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge import docker_containers
from boxmunge.commands import release_config
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.deploy_window_git import leftover_refusal
from boxmunge.docker_containers import HeldBind
from boxmunge.project_registry import add_project
from boxmunge.release_txn import load_txn
from tests.bundle_helpers import place_bundle
from tests.git_helpers import commit, git
from tests.git_project_helpers import git_manifest, git_project
from tests.stage_helpers import staging_docker_off
from tests.txn_helpers import crash_at, docker_off, hook_manifest

V1, V2 = "2026-10-16T090000000000", "2026-10-16T100000000000"
HOOK = "tools/migrate.sh"
SCRIPT = {HOOK: "#!/bin/sh\necho v2\n"}


@pytest.mark.parametrize("checked", [(".",), ("lib", ".")])
def test_whole_checkout_refusal_lists_files_and_preserves_data(tmp_path, checked) -> None:
    repo = tmp_path / "repo"
    message = leftover_refusal("Deploy", "prod-deploy myapp", repo,
                               ["lib/extra.py", ".env", "uploads/photo.jpg"], checked)
    assert "-fdx" not in message
    assert f"git -C {repo} clean -ndx -- ':(literal).'" in message
    assert "directories may hold data" in message
    assert "move them out of repo/" in message
    assert "data belongs under data/" in message
    assert "delete them by name" in message


@pytest.fixture(autouse=True)
def scratch_in_test_directory(tmp_path, monkeypatch):
    monkeypatch.setattr("boxmunge.bundle.BUNDLE_SCRATCH", tmp_path)
    monkeypatch.setattr("boxmunge.commands.deploy_window_git.BUNDLE_SCRATCH", tmp_path)


@pytest.fixture
def held(paths, monkeypatch):
    sources: list[str] = []

    def binds(compose_project: str) -> list[HeldBind]:
        if compose_project != "myapp":
            return []
        pdir = paths.project_dir("myapp")
        return [HeldBind("web", "myapp-web-1", str(pdir / rel)) for rel in sources]
    monkeypatch.setattr(docker_containers, "writable_binds_held", binds)
    return sources


def _deploy(paths, rc=0):
    seen: list[str] = []

    def hook(*_args, **_kwargs) -> int:
        seen.append((paths.project_dir("myapp") / HOOK).read_text())
        return rc
    with docker_off(), patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", hook):
        code = run_deploy("myapp", paths, ref=V2)
    return code, seen


def test_a_writer_found_after_the_hook_ran_never_lets_the_files_on_disk_run(
        paths, held, capsys) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
    pdir = paths.project_dir("myapp")
    place_bundle(paths, timestamp=V2, files={"manifest.yml": hook_manifest(HOOK), **SCRIPT})
    code, seen = _deploy(paths, rc=1)  # the hook fails: the install stays at hook_started
    assert code == 1 and len(seen) == 1
    assert load_txn(paths, "myapp").phase == "hook_started"
    capsys.readouterr()
    held.append("tools")
    (pdir / HOOK).write_text("#!/bin/sh\necho changed\n")  # the container's doing
    code, seen = _deploy(paths)
    assert code == 1 and not seen
    err = capsys.readouterr().err
    assert "already ran" in err and "stop it and run" not in err
    txn = load_txn(paths, "myapp")
    assert txn.phase == "previous_kept" and txn.data_may_have_changed()
    held.clear()
    code, seen = _deploy(paths)  # its bundle was consumed: nothing on disk is run
    assert code == 1 and not seen
    place_bundle(paths, timestamp=V2, files={"manifest.yml": hook_manifest(HOOK), **SCRIPT})
    code, seen = _deploy(paths)
    assert code == 0 and seen == ["#!/bin/sh\necho v2\n"]


RW_LIB = "services:\n  web:\n    image: nginx\n    volumes:\n      - ./repo/lib:/lib\n"
RO_LIB = "services:\n  web:\n    image: nginx\n    volumes:\n      - ./repo/lib:/lib:ro\n"
GIT_HOOK = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"


def _git_v1(paths, tmp_path):
    pdir, work = git_project(paths, tmp_path, compose=RW_LIB,
                             files={"lib/migrate.py": "import json\n"})
    return pdir, work


def _git_v2(work, tmp_path, compose=RO_LIB) -> str:
    return commit(work, {"compose.yml": compose,
                         "manifest.yml": git_manifest(tmp_path / "origin.git", extra=GIT_HOOK),
                         "boxmunge-scripts/migrate.sh": "#!/bin/sh\ntrue\n"}, "v2")


def test_git_deploy_refuses_files_left_in_a_formerly_writable_dir(
        paths, tmp_path, capsys) -> None:
    pdir, work = _git_v1(paths, tmp_path)
    before = git("rev-parse", "HEAD", cwd=pdir / "repo")
    (pdir / "repo/lib/json.py").write_text("planted\n")
    _git_v2(work, tmp_path)
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as hook:
        assert run_deploy("myapp", paths) == 1
    hook.assert_not_called()
    assert git("rev-parse", "HEAD", cwd=pdir / "repo") == before
    assert load_txn(paths, "myapp") is None
    err = capsys.readouterr().err
    assert "repo/lib/json.py" in err
    assert f"git -C {pdir / 'repo'} clean -ndx -- ':(literal)lib'" in err
    assert "-fdx" not in err
    assert "move them out of repo/" in err and "as the deploy user" in err
    assert (pdir / "repo/lib/json.py").exists()  # never deleted
    (pdir / "repo/lib/json.py").unlink()  # the operator reviewed and removed it
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", return_value=0):
        assert run_deploy("myapp", paths) == 0


def test_git_files_left_where_the_new_release_still_writes_are_its_data(
        paths, tmp_path) -> None:
    pdir, work = _git_v1(paths, tmp_path)
    (pdir / "repo/lib/upload.bin").write_text("data\n")
    _git_v2(work, tmp_path, compose=RW_LIB)
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", return_value=0):
        assert run_deploy("myapp", paths) == 0
    assert (pdir / "repo/lib/upload.bin").exists()


def test_git_files_left_after_the_first_check_refuse_the_hook(paths, tmp_path, capsys) -> None:
    pdir, work = _git_v1(paths, tmp_path)
    (pdir / "repo/stray.txt").write_text("x\n")  # untracked, outside lib/
    _git_v2(work, tmp_path)
    real = release_config.decide_release_users

    def plant_then_build(*args, **kwargs):
        (pdir / "repo/lib/json.py").write_text("planted\n")
        return real(*args, **kwargs)
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.decide_release_users", plant_then_build), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as hook:
        assert run_deploy("myapp", paths) == 1
    hook.assert_not_called()
    assert load_txn(paths, "myapp").phase == "previous_kept"
    assert "repo/lib/json.py" in capsys.readouterr().err


SPACED = ("services:\n  web:\n    image: nginx\n    volumes:\n"
          "      - './repo/my data:/d'\n")


def _spaced_v1(paths, tmp_path):
    return git_project(paths, tmp_path, compose=SPACED, files={"my data/.keep": ""})


def test_git_files_left_without_a_hook_are_left_to_the_release(paths, tmp_path) -> None:
    """No hook: the host runs nothing from repo/ before the switch."""
    pdir, work = _spaced_v1(paths, tmp_path)
    (pdir / "repo/my data/user-upload.jpg").write_text("jpg\n")
    commit(work, {"compose.yml": "services:\n  web:\n    image: nginx\n"}, "v2")
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 0
    assert (pdir / "repo/my data/user-upload.jpg").exists()


def test_git_leftover_refusal_quotes_a_directory_with_a_space(
        paths, tmp_path, capsys) -> None:
    pdir, work = _spaced_v1(paths, tmp_path)
    (pdir / "repo/my data/user-upload.jpg").write_text("jpg\n")
    _git_v2(work, tmp_path, compose="services:\n  web:\n    image: nginx\n")
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as hook:
        assert run_deploy("myapp", paths) == 1
    hook.assert_not_called()
    err = capsys.readouterr().err
    assert "repo/my data/user-upload.jpg" in err
    assert "clean -ndx -- ':(literal)my data'" in err
    assert "-fdx" not in err
    assert "move them out of repo/" in err


def test_a_writer_found_on_resuming_at_the_switch_is_reported_plainly(
        paths, held, capsys) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
    place_bundle(paths, timestamp=V2, files={"manifest.yml": hook_manifest(HOOK), **SCRIPT})
    assert crash_at("txn.switching", lambda: _deploy(paths)) == 137
    assert load_txn(paths, "myapp").phase == "switching"
    capsys.readouterr()
    held.append("tools")
    code, seen = _deploy(paths)
    assert code == 1 and not seen
    err = capsys.readouterr().err
    assert "reached its switch" in err and "failed" not in err
    assert load_txn(paths, "myapp").phase == "switching"


@pytest.mark.parametrize("leftover", ["lib/extra.py", "lib/__pycache__/cached.pyc",
                                       "extra.py"])
def test_git_hook_checks_leftovers_after_an_intermediate_hookless_release(
        paths, tmp_path, capsys, leftover) -> None:
    pdir, work = _git_v1(paths, tmp_path)
    commit(work, {"compose.yml": RO_LIB, ".gitignore": "__pycache__/\n"}, "read only")
    target = pdir / "repo" / leftover
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("leftover\n")
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 0
    before = git("rev-parse", "HEAD", cwd=pdir / "repo")
    commit(work, {"manifest.yml": git_manifest(
        tmp_path / "origin.git", extra="deploy:\n  pre_deploy: python3 repo/lib/migrate.py\n")},
        "hook")
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as hook:
        assert run_deploy("myapp", paths) == 1
    hook.assert_not_called()
    assert git("rev-parse", "HEAD", cwd=pdir / "repo") == before
    err = capsys.readouterr().err
    assert f"repo/{leftover}" in err
    assert "-fdx" not in err
    assert f"git -C {pdir / 'repo'} clean -ndx -- ':(literal).'" in err
    assert "directories may hold data" in err
    target.unlink()
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", return_value=0) as hook:
        assert run_deploy("myapp", paths) == 0
    hook.assert_called_once()


def test_git_hook_rechecks_a_previously_clean_checkout_before_running(
        paths, tmp_path, capsys) -> None:
    pdir, work = git_project(paths, tmp_path, compose=RO_LIB,
                             files={"lib/migrate.py": "print()\n"})
    commit(work, {"manifest.yml": git_manifest(
        tmp_path / "origin.git", extra="deploy:\n  pre_deploy: python3 repo/lib/migrate.py\n")},
        "hook")
    real = release_config.decide_release_users

    def leave_then_build(*args, **kwargs):
        (pdir / "repo/lib/extra.py").write_text("leftover\n")
        return real(*args, **kwargs)

    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.decide_release_users", leave_then_build), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as hook:
        assert run_deploy("myapp", paths) == 1
    hook.assert_not_called()
    assert "repo/lib/extra.py" in capsys.readouterr().err
