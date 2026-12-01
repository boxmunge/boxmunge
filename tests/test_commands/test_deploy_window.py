# SPDX-License-Identifier: Apache-2.0
"""A deploy, promote or rollback refuses while a live container of the
release it replaces holds a read-write mount over what it runs: before it
installs anything, and again before its build and hook, after which the
next run installs the files again (commands/deploy_window)."""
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
from tests.git_helpers import commit, git
from tests.git_project_helpers import git_manifest, git_project
from tests.stage_helpers import staging_docker_off
from tests.txn_helpers import docker_off, hook_manifest

V1, V2 = "2026-10-16T090000000000", "2026-10-16T100000000000"
HOOK = "tools/migrate.sh"


def _script(version: str) -> dict[str, str]:
    return {HOOK: f"#!/bin/sh\necho {version}\n"}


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


class _Hook:
    """run_pre_deploy_hook, recording the script it would run."""

    def __init__(self, pdir) -> None:
        self.pdir, self.ran = pdir, []

    def __call__(self, *_args, **_kwargs) -> int:
        self.ran.append((self.pdir / HOOK).read_text())
        return 0


def _deploy(paths, ref=V2):
    hook = _Hook(paths.project_dir("myapp"))
    with docker_off() as up, \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", hook):
        rc = run_deploy("myapp", paths, ref=ref)
    return rc, hook, up


def test_deploy_refuses_before_installing_anything(paths, v1, held, capsys) -> None:
    _bundle(paths, V2, {**_script("v2"), "VERSION": "v2\n"})
    held.append("tools")
    rc, hook, up = _deploy(paths)
    assert rc == 1 and not hook.ran
    up.assert_not_called()
    assert load_txn(paths, "myapp") is None
    assert (v1 / "VERSION").read_text() == "v1\n" and not (v1 / HOOK).exists()
    err = capsys.readouterr().err
    assert "service web (container myapp-web-1)" in err and HOOK in err
    assert "Nothing was installed" in err and "docker stop myapp-web-1" in err
    assert f"run 'prod-deploy myapp --ref myapp-{V2}' again" in err
    held.clear()  # the operator stopped the container; the bundle is still there
    rc, hook, _up = _deploy(paths)
    assert rc == 0 and hook.ran == ["#!/bin/sh\necho v2\n"]


def test_files_changed_after_a_late_refusal_are_installed_again(
        paths, v1, held, capsys) -> None:
    """A container that starts again after the first check: the hook's check
    refuses, and the files it could have changed are never run."""
    _bundle(paths, V2, _script("v2"))
    held.append("tools")
    with patch("boxmunge.commands.deploy_tree.candidate_tree_writes", return_value=[]):
        rc, hook, _up = _deploy(paths)
    assert rc == 1 and not hook.ran
    assert load_txn(paths, "myapp").phase == "previous_kept"
    assert "installs them again" in capsys.readouterr().err
    (v1 / HOOK).write_text("#!/bin/sh\necho changed\n")  # the container's doing
    held.clear()
    rc, hook, _up = _deploy(paths)  # its bundle was consumed: nothing on disk is run
    assert rc == 1 and not hook.ran
    assert "Upload" in capsys.readouterr().err
    _bundle(paths, V2, _script("v2"))
    rc, hook, _up = _deploy(paths)
    assert rc == 0 and hook.ran == ["#!/bin/sh\necho v2\n"]


def test_deploy_proceeds_when_current_containers_mount_only_data(paths, v1, held) -> None:
    _bundle(paths, V2, _script("v2"))
    held.append("data")
    rc, hook, _up = _deploy(paths)
    assert rc == 0 and len(hook.ran) == 1


@pytest.fixture
def two_with_hooks(paths, held):
    add_project("myapp", paths)
    for ts, version in ((V1, "v1"), (V2, "v2")):
        _bundle(paths, ts, {**_script(version), "VERSION": f"{version}\n"})
        with docker_off(), patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook",
                                 return_value=0):
            assert run_deploy("myapp", paths, ref=ts) == 0
    return paths.project_dir("myapp")


def _rollback(paths):
    hook = _Hook(paths.project_dir("myapp"))
    with docker_off() as up, patch("boxmunge.commands.rollback.run_pre_deploy_hook", hook):
        rc = run_rollback("myapp", paths, yes=True)
    return rc, hook, up


def test_rollback_refuses_before_restoring_anything(
        paths, two_with_hooks, held, capsys) -> None:
    held.append("tools")
    rc, hook, up = _rollback(paths)
    assert rc == 1 and not hook.ran
    up.assert_not_called()
    assert load_txn(paths, "myapp") is None
    assert (two_with_hooks / "VERSION").read_text() == "v2\n"
    err = capsys.readouterr().err
    assert "service web (container myapp-web-1)" in err and HOOK in err
    assert "does not stop the container itself" in err
    assert "docker stop myapp-web-1" in err and "run 'rollback myapp' again" in err
    held.clear()
    rc, hook, _up = _rollback(paths)
    assert rc == 0 and hook.ran == ["#!/bin/sh\necho v1\n"]


def test_rollback_files_changed_after_a_late_refusal_are_installed_again(
        paths, two_with_hooks, held) -> None:
    held.append("tools")
    with patch("boxmunge.commands.rollback.candidate_tree_writes", return_value=[]):
        rc, hook, _up = _rollback(paths)
    assert rc == 1 and not hook.ran
    assert load_txn(paths, "myapp").phase == "committed"
    (two_with_hooks / HOOK).write_text("#!/bin/sh\necho changed\n")
    held.clear()
    rc, hook, _up = _rollback(paths)
    assert rc == 0 and hook.ran == ["#!/bin/sh\necho v1\n"]


def test_git_deploy_refuses_before_checking_out(paths, tmp_path, held, capsys) -> None:
    pdir, work = git_project(paths, tmp_path, files={"lib/util.py": "x = 1\n"})
    before = git("rev-parse", "HEAD", cwd=pdir / "repo")
    hook = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"
    tip = commit(work, {"manifest.yml": git_manifest(tmp_path / "origin.git", extra=hook),
                        "boxmunge-scripts/migrate.sh": "#!/bin/sh\ntrue\n"}, "hook")
    held.append("repo/lib")
    with staging_docker_off() as docker, \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook") as run_hook:
        assert run_deploy("myapp", paths) == 1
    run_hook.assert_not_called()
    docker["up"].assert_not_called()
    assert git("rev-parse", "HEAD", cwd=pdir / "repo") == before
    assert load_txn(paths, "myapp") is None
    err = capsys.readouterr().err
    assert "repo/lib/util.py" in err and "docker stop myapp-web-1" in err
    assert f"run 'prod-deploy myapp --ref {tip}' again" in err


def test_git_files_changed_after_a_late_refusal_are_checked_out_again(
        paths, tmp_path, held) -> None:
    pdir, work = git_project(paths, tmp_path, files={"lib/util.py": "x = 1\n"})
    hook = "deploy:\n  pre_deploy: './boxmunge-scripts/migrate.sh'\n"
    commit(work, {"manifest.yml": git_manifest(tmp_path / "origin.git", extra=hook),
                  "boxmunge-scripts/migrate.sh": "#!/bin/sh\ntrue\n"}, "hook")
    held.append("repo/lib")
    seen: list[str] = []

    def run_hook(*_args, **_kwargs) -> int:
        seen.append((pdir / "repo/lib/util.py").read_text())
        return 0
    with staging_docker_off(), \
            patch("boxmunge.commands.git_deploy.candidate_commit_writes", return_value=[]), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", run_hook):
        assert run_deploy("myapp", paths) == 1
    assert not seen and load_txn(paths, "myapp").phase == "previous_kept"
    (pdir / "repo/lib/util.py").write_text("x = 'changed'\n")
    held.clear()
    with staging_docker_off(), \
            patch("boxmunge.commands.deploy_tree.run_pre_deploy_hook", run_hook):
        assert run_deploy("myapp", paths) == 0
    assert seen == ["x = 1\n"]
