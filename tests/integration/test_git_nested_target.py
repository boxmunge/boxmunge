# SPDX-License-Identifier: Apache-2.0
"""A git project whose manifest is in a subdirectory (add-git-project
--manifest), against real Docker, Compose and git. One repository holds two
targets, deploy/uat and deploy/prod; each is registered as its own project
and runs its own manifest and compose.yml. Compose resolves a relative path
against the PROJECT directory, where the checkout is ./repo, so a nested
compose writes ./repo/deploy/<target>/conf.
"""
from __future__ import annotations

import json
import os
import shutil
import uuid
from contextlib import contextmanager

import pytest
import yaml

from boxmunge.commands.add_git_project_cmd import run_add_git_project
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.compose_guard import ComposeRefused, check_start
from tests.snapshot_signing_helpers import trust_backup_signer
from tests.bundle_helpers import manifest_text
from tests.git_helpers import commit, origin_with
from tests.integration.docker_images import BUSYBOX, docker, ensure_busybox
from tests.integration.slot_release import no_caddy, remove, working_dir

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not on PATH"),
    pytest.mark.usefixtures("helper_image"),
]
_LOOP = ["sh", "-c", "trap 'exit 0' TERM; while :; do sleep 1; done"]
_ULID = {"uat": "01TESTULID0000000000000011", "prod": "01TESTULID0000000000000012"}


def _manifest_path(target: str) -> str:
    return f"deploy/{target}/manifest.yml"


def _target_files(name: str, target: str, origin, version: str, *,
                  bind: str | None = None) -> dict[str, str]:
    """One target's files: its manifest, a compose.yml that binds its conf/
    (as `bind`, by default the project-relative ./repo/deploy/<target>/conf)
    and the conf file, whose content says which target and version it is."""
    manifest = yaml.safe_load(manifest_text(name, _ULID[target], image_users=True))
    manifest.update(schema_version=3, source="git", repo=str(origin), ref="main")
    manifest["services"] = {"app": {"internal": True, "writable": {"external": True}}}
    source = bind or f"./repo/deploy/{target}/conf"
    app = {"image": BUSYBOX, "command": _LOOP, "network_mode": "none",
           "environment": {"TARGET": target, "VERSION": version},
           "volumes": [f"{source}:/etc/app:ro"]}
    return {_manifest_path(target): yaml.safe_dump(manifest),
            f"deploy/{target}/compose.yml": yaml.safe_dump({"services": {"app": app}}),
            f"deploy/{target}/conf/settings": f"{target}-{version}"}


def _release(names: dict[str, str], origin, version: str, **kw) -> dict[str, str]:
    files: dict[str, str] = {}
    for target, name in names.items():
        files.update(_target_files(name, target, origin, version, **kw))
    return files


def _runs(container: str, target: str, version: str) -> bool:
    env = dict(p.split("=", 1) for p in json.loads(
        docker("inspect", "--format", "{{json .Config.Env}}", container)))
    return (env["TARGET"], env["VERSION"], docker("exec", container, "cat", "/etc/app/settings")) \
        == (target, version, f"{target}-{version}")


@contextmanager
def nested_projects(paths, tmp_path, targets=("uat",), **kw):
    """({target: project name}, work clone, origin): the targets' files at v1
    committed to one origin and each registered with --manifest; every
    container, volume and network of them and their staging is removed after."""
    ensure_busybox()
    tag = uuid.uuid4().hex[:8]
    names = {t: f"bmn{tag}-{t}" for t in targets}
    origin, work = origin_with(tmp_path, {"README": "x\n"})
    commit(work, _release(names, origin, "v1", **kw), "v1")
    try:
        for target, name in names.items():
            assert run_add_git_project(name, str(origin), paths, ref="main",
                                       manifest=_manifest_path(target)) == 0
        yield names, work, origin
    finally:
        for name in names.values():
            remove(f"{name}-staging")
            remove(name)


def test_a_nested_compose_binds_a_path_relative_to_the_project_dir(paths, tmp_path) -> None:
    with nested_projects(paths, tmp_path) as (names, _work, _origin), no_caddy():
        name, pdir = names["uat"], paths.project_dir(names["uat"])
        assert run_deploy(name, paths) == 0
        assert _runs(f"{name}-app-1", "uat", "v1")
        assert working_dir(f"{name}-app-1") == str(pdir)
        assert os.readlink(pdir / "compose.yml") == str(pdir / "repo/deploy/uat/compose.yml")


def test_a_compose_written_for_its_own_folder_is_warned_about(paths, tmp_path, capsys) -> None:
    """./conf exists only under repo/deploy/uat/: the project dir has none."""
    with nested_projects(paths, tmp_path, bind="./conf"):
        out = capsys.readouterr().out
    assert "did you mean './repo/deploy/uat/conf'?" in out


def test_two_targets_of_one_repo_deploy_stage_promote_and_roll_back_apart(
        paths, tmp_path) -> None:
    with nested_projects(paths, tmp_path, ("uat", "prod")) as (names, work, origin), no_caddy():
        uat, prod = names["uat"], names["prod"]
        for target, name in names.items():
            assert run_deploy(name, paths) == 0
            assert _runs(f"{name}-app-1", target, "v1")
        commit(work, _release(names, origin, "v2"), "v2")
        assert run_stage(uat, paths) == 0
        assert _runs(f"{uat}-staging-app-1", "uat", "v2")
        assert _runs(f"{uat}-app-1", "uat", "v1") and _runs(f"{prod}-app-1", "prod", "v1")
        assert run_promote(uat, paths) == 0
        assert _runs(f"{uat}-app-1", "uat", "v2") and _runs(f"{prod}-app-1", "prod", "v1")
        trust_backup_signer(paths, uat)
        assert run_rollback(uat, paths, yes=True) == 0
        assert _runs(f"{uat}-app-1", "uat", "v1") and _runs(f"{prod}-app-1", "prod", "v1")
        assert run_deploy(prod, paths) == 0
        assert _runs(f"{prod}-app-1", "prod", "v2") and _runs(f"{uat}-app-1", "uat", "v1")


def _swap_to_the_other_target(pdir, linked: str) -> None:
    (pdir / linked).unlink()
    os.symlink(pdir / "repo" / "deploy" / "prod" / linked, pdir / linked)


@pytest.mark.parametrize("linked", ["compose.yml", "manifest.yml"])
def test_a_link_to_the_other_targets_file_is_refused_at_deploy(
        paths, tmp_path, capsys, linked) -> None:
    with nested_projects(paths, tmp_path, ("uat", "prod")) as (names, _work, _origin), no_caddy():
        name = names["uat"]
        _swap_to_the_other_target(paths.project_dir(name), linked)
        capsys.readouterr()
        assert run_deploy(name, paths) != 0
        seen = capsys.readouterr()
        assert "repo/deploy/uat/" in seen.out + seen.err
        assert docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={name}") == ""


@pytest.mark.parametrize("linked", ["compose.yml", "manifest.yml"])
def test_a_link_to_the_other_targets_file_is_refused_at_start(paths, tmp_path, linked) -> None:
    """After a normal deploy (no install left open), the start check reaches
    the link check and refuses; the running container is left alone."""
    with nested_projects(paths, tmp_path, ("uat", "prod")) as (names, _work, _origin), no_caddy():
        name = names["uat"]
        assert run_deploy(name, paths) == 0
        inspect = ("inspect", "--format", "{{.Id}} {{.State.StartedAt}}", f"{name}-app-1")
        before = docker(*inspect)
        _swap_to_the_other_target(paths.project_dir(name), linked)
        with pytest.raises(ComposeRefused, match="not a link"):
            check_start(paths, name, component="upgrade", compose_files=["compose.yml"])
        assert docker(*inspect) == before


def test_a_refused_registration_removes_its_clone_and_can_be_rerun(paths, tmp_path) -> None:
    """The manifest names another project: registering it under this name is
    refused, leaves nothing, and the corrected command then runs."""
    right, wrong = f"bmn{uuid.uuid4().hex[:8]}", f"bmn{uuid.uuid4().hex[:8]}"
    origin, work = origin_with(tmp_path, {"README": "x\n"})
    commit(work, _target_files(right, "uat", origin, "v1"), "v1")
    assert run_add_git_project(wrong, str(origin), paths, ref="main",
                               manifest=_manifest_path("uat")) == 1
    assert not os.path.lexists(paths.project_dir(wrong))
    assert run_add_git_project(right, str(origin), paths, ref="main",
                               manifest=_manifest_path("uat")) == 0
