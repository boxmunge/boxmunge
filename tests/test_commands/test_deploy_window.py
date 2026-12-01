# SPDX-License-Identifier: Apache-2.0
"""A deploy, promote or rollback refuses before its image build and its
pre_deploy hook while a live container of the release it replaces holds a
read-write mount over what it runs (commands/deploy_window)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from boxmunge import docker_containers
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.rollback import run_rollback
from boxmunge.docker_containers import HeldBind
from boxmunge.project_registry import add_project
from boxmunge.release_txn import load_txn
from tests.bundle_helpers import place_bundle
from tests.git_helpers import commit
from tests.git_project_helpers import git_manifest, git_project
from tests.stage_helpers import staging_docker_off
from tests.txn_helpers import docker_off, hook_manifest

V1, V2 = "2026-10-16T090000000000", "2026-10-16T100000000000"
HOOK = "tools/migrate.sh"
SCRIPT = {"tools/migrate.sh": "#!/bin/sh\ntrue\n"}


@pytest.fixture
def held(paths, monkeypatch):
    """Production's live read-write binds, as project-relative sources."""
    sources: list[str] = []

    def binds(compose_project: str) -> list[HeldBind]:
        if compose_project != "myapp":
            return []
        pdir = paths.project_dir("myapp")
        return [HeldBind("web", "myapp-web-1", str(pdir / rel)) for rel in sources]
    monkeypatch.setattr(docker_containers, "writable_binds_held", binds)
    return sources


def _bundle(paths, ts, files, *, hook: str | None = HOOK) -> None:
    manifest = {"manifest.yml": hook_manifest(hook)} if hook else {}
    place_bundle(paths, timestamp=ts, files={**manifest, **files})


@pytest.fixture
def v1(paths, held):
    add_project("myapp", paths)
    _bundle(paths, V1, {"VERSION": "v1\n"}, hook=None)
    with docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
    return paths.project_dir("myapp")


def _deploy(paths, ref=V2):
    with docker_off() as up, \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", return_value=0) as hook:
        rc = run_deploy("myapp", paths, ref=ref)
    return rc, hook, up


def test_deploy_refuses_while_current_container_writes_pre_deploy_dir(
        paths, v1, held, capsys) -> None:
    _bundle(paths, V2, SCRIPT)
    held.append("tools")
    with patch("boxmunge.commands.deploy_tree.decide_release_users") as build:
        rc, hook, up = _deploy(paths)
    assert rc == 1
    build.assert_not_called()
    hook.assert_not_called()
    up.assert_not_called()
    assert load_txn(paths, "myapp").phase == "installed"
    err = capsys.readouterr().err
    assert "service web (container myapp-web-1)" in err and HOOK in err
    assert "docker stop myapp-web-1" in err and "two steps" in err


def test_a_refused_install_is_refused_again_on_rerun_and_finishes_once_stopped(
        paths, v1, held, capsys) -> None:
    _bundle(paths, V2, SCRIPT)
    held.append("tools")
    assert _deploy(paths)[0] == 1
    rc, hook, _up = _deploy(paths)
    assert rc == 1
    hook.assert_not_called()
    assert load_txn(paths, "myapp").phase == "installed"
    held.clear()  # the operator stopped the container
    rc, hook, up = _deploy(paths)
    assert rc == 0
    hook.assert_called_once()
    up.assert_called()
    assert load_txn(paths, "myapp") is None


def test_deploy_proceeds_when_current_containers_mount_only_data(paths, v1, held) -> None:
    _bundle(paths, V2, SCRIPT)
    held.append("data")
    rc, hook, _up = _deploy(paths)
    assert rc == 0
    hook.assert_called_once()


def test_rollback_refuses_while_current_container_writes_hook_dir(
        paths, held, capsys) -> None:
    add_project("myapp", paths)
    for ts, version in ((V1, "v1\n"), (V2, "v2\n")):
        _bundle(paths, ts, {**SCRIPT, "VERSION": version})
        with docker_off(), patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook",
                                 return_value=0):
            assert run_deploy("myapp", paths, ref=ts) == 0
    held.append("tools")
    with docker_off() as up, \
            patch("boxmunge.commands.rollback.run_pre_deploy_hook", return_value=0) as hook:
        assert run_rollback("myapp", paths, yes=True) == 1
    hook.assert_not_called()
    up.assert_not_called()
    err = capsys.readouterr().err
    assert "service web (container myapp-web-1)" in err and HOOK in err
    assert "docker stop myapp-web-1" in err and "'rollback myapp' again" in err
    held.clear()
    with docker_off(), \
            patch("boxmunge.commands.rollback.run_pre_deploy_hook", return_value=0) as hook:
        assert run_rollback("myapp", paths, yes=True) == 0
    hook.assert_called_once()


def test_git_deploy_refuses_while_current_container_writes_tracked_code(
        paths, tmp_path, held, capsys) -> None:
    pdir, work = git_project(paths, tmp_path, files={"lib/util.py": "x = 1\n"})
    hook = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"
    commit(work, {"manifest.yml": git_manifest(tmp_path / "origin.git", extra=hook),
                  "boxmunge-scripts/migrate.sh": "#!/bin/sh\ntrue\n"}, "hook")
    held.append("repo/lib")
    with staging_docker_off() as docker, \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as run_hook:
        assert run_deploy("myapp", paths) == 1
    run_hook.assert_not_called()
    docker["up"].assert_not_called()
    err = capsys.readouterr().err
    assert "repo/lib/util.py" in err and "docker stop myapp-web-1" in err
