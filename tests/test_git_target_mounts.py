# SPDX-License-Identifier: Apache-2.0
"""A nested git target's files are protected from containers as the top
level's are (compose_own_files.target_entries): no read-write bind mount of
its manifest, compose.yml or boxmunge-scripts/, or of a directory holding
them, whether declared, held by a running container or by an existing one.
Another target's directory is not this project's. The project state is
made directly: no command records a nested target yet."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

from boxmunge import bind_sources, compose_guard
from boxmunge.compose_own_files import held_write_problems, own_file_problems
from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.git_target import GitTarget, record_target
from boxmunge.paths import BoxPaths

UAT = GitTarget("deploy/uat/manifest.yml")


def _project(paths: BoxPaths) -> Path:
    pdir = paths.project_dir("myapp")
    (pdir / "repo" / "deploy" / "uat").mkdir(parents=True, exist_ok=True)
    (pdir / "repo" / "deploy" / "prod").mkdir(parents=True, exist_ok=True)
    record_target(paths, "myapp", UAT)
    return pdir


def _validate(paths: BoxPaths, volumes: list) -> None:
    pdir = _project(paths)
    compose = pdir / "compose.yml"
    svc: dict[str, Any] = {"image": "nginx", "volumes": volumes}
    compose.write_text(yaml.safe_dump({"services": {"web": svc}}))
    validate_user_compose(compose, paths, project_name="myapp")


REFUSED = {
    "scripts": ("./repo/deploy/uat/boxmunge-scripts:/x", "repo/deploy/uat/boxmunge-scripts"),
    "manifest": ("./repo/deploy/uat/manifest.yml:/x", "repo/deploy/uat/manifest.yml"),
    "compose": ("./repo/deploy/uat/compose.yml:/x", "repo/deploy/uat/compose.yml"),
    "target dir": ("./repo/deploy/uat:/x", "repo/deploy/uat/boxmunge-scripts"),
    "a dir above it": ("./repo/deploy:/x", "repo/deploy/uat/boxmunge-scripts"),
    "trailing slash": ("./repo/deploy/uat/:/x", "repo/deploy/uat/boxmunge-scripts"),
    "scripts, trailing slash": ("./repo/deploy/uat/boxmunge-scripts/:/x",
                                "repo/deploy/uat/boxmunge-scripts"),
}


@pytest.mark.parametrize("volume,named", REFUSED.values(), ids=REFUSED.keys())
def test_a_rw_mount_of_the_targets_files_is_refused(paths, volume, named) -> None:
    with pytest.raises(ComposeSecurityError, match="read-write") as e:
        _validate(paths, [volume])
    assert f"rewrite {named}," in str(e.value)


@pytest.mark.parametrize("volume", ["./repo/deploy/prod:/x", "./repo/boxmunge-scripts:/x",
                                    "./repo/deploy/uat2:/x", "./repo/deploy/uat2/:/x",
                                    "./repo/deploy/uat-data:/x",
                                    "./repo/deploy/uat/boxmunge-scripts:/x:ro"])
def test_another_targets_files_and_read_only_mounts_are_allowed(paths, volume) -> None:
    _validate(paths, [volume])


def test_the_manifest_is_protected_even_when_the_link_points_elsewhere(paths) -> None:
    """The protection follows the recorded target, not the project's links."""
    pdir = _project(paths)
    os.symlink(pdir / "repo" / "deploy" / "prod" / "manifest.yml", pdir / "manifest.yml")
    with pytest.raises(ComposeSecurityError, match="repo/deploy/uat/manifest.yml"):
        _validate(paths, ["./repo/deploy/uat/manifest.yml:/x"])


def _scripts_mount(pdir: Path, rel: str) -> dict:
    return {"services": {"web": {"image": "nginx", "volumes": [
        {"type": "bind", "source": str(pdir / rel), "target": "/x"}]}}}


def test_an_installed_release_never_keeps_a_nested_scripts_mount(paths) -> None:
    """The top level's scripts are tolerated at a start (protected since
    0.12, so a release may predate the rule); a nested target's cannot."""
    pdir = _project(paths)
    doc = _scripts_mount(pdir, "repo/deploy/uat/boxmunge-scripts")
    started = own_file_problems(doc, pdir, pdir, [], target=UAT, installed=True)
    assert not started.tolerated
    assert "repo/deploy/uat/boxmunge-scripts" in started.refused[0]
    top = own_file_problems(_scripts_mount(pdir, "repo/boxmunge-scripts"), pdir, pdir, [],
                            target=GitTarget(), installed=True)
    assert not top.refused and "boxmunge-scripts" in top.tolerated[0]


def test_an_existing_container_holding_the_targets_compose_rw_must_be_replaced(
        paths) -> None:
    pdir = _project(paths)
    (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    held = [(str(pdir / "repo/deploy/uat/compose.yml"), True)]
    with patch("boxmunge.compose_guard.docker_containers.container_bind_sources",
               return_value=held):
        found = compose_guard.stale_containers(paths, "myapp", component="test",
                                               compose_files=["compose.yml"])
    assert found and "repo/deploy/uat/compose.yml" in found


def test_a_running_rw_mount_over_the_targets_scripts_stops_the_install(paths) -> None:
    pdir = _project(paths)
    held = [("web", "myapp-web-1", str(pdir / "repo/deploy/uat/boxmunge-scripts"))]
    model = {"services": {"web": {"image": "nginx"}}}
    found = held_write_problems(held, model, pdir, pdir, [], [], target=UAT)
    assert [w.hit for w in found] == ["repo/deploy/uat/boxmunge-scripts"]
    assert held_write_problems(held, model, pdir, pdir, [], [], target=GitTarget()) == []


def test_a_nested_compose_rewritten_after_the_deploy_is_refused_at_start(paths) -> None:
    """The project's links lead into the target's directory: a container
    that rewrote the file there is caught by the recorded hashes."""
    pdir = _project(paths)
    for name in ("compose.yml", "manifest.yml"):
        (pdir / "repo/deploy/uat" / name).write_text(f"{name}\n")
        os.symlink(pdir / "repo/deploy/uat" / name, pdir / name)
    recorded = bind_sources.control_hashes(pdir, [])
    (pdir / "repo/deploy/uat/compose.yml").write_text("services: {}\n")
    with pytest.raises(bind_sources.BindSourceError, match="compose.yml changed"):
        bind_sources.check_control(pdir, [], recorded, redo="redeploy")
