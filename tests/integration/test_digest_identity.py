# SPDX-License-Identifier: Apache-2.0
"""Two projects on one tag each run their own approved digest across a restart.

Image tags are global to the Docker daemon: when the tag one project runs
moves (another project's deploy, a pull), a restart that runs the tag runs
the new image in every project that uses it. The overlay runs each
approved service as `<repository>@<approved digest>` instead, and the start
check (supply_chain.start_check) refuses an overlay that would run the tag.
Real daemon, real throwaway registry, real deploys and restart.
"""
from __future__ import annotations

import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from boxmunge.commands.upgrade_steps import restart_projects
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import ComposeRefused, compose_up_checked
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.ledger import (
    Approval, Entry, Ledger, Seen, update_ledger,
)
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration import image_identity_cases as ic
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

FILES = ["compose.yml", "compose.boxmunge.yml"]


def _docker(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["docker", *args], cwd=cwd, check=True, capture_output=True,
                          text=True, timeout=300).stdout.strip()


def _push(tmp_path: Path, ref: str, version: str) -> str:
    """Push an image whose /version says `version` as `ref`, then pull the
    tag, as a deploy or container update would (the daemon's tag names it),
    and its digest, as the release paths do before they run it: a start
    pulls nothing. No attestations, so the image is one manifest and the
    digest pushed is the one pulled."""
    d = tmp_path / f"img-{version}"
    d.mkdir()
    (d / "Dockerfile").write_text(f"FROM {nc.BUSYBOX}\nRUN echo {version} > /version\n")
    _docker("build", "-q", "--provenance=false", "--sbom=false", "-t", ref, str(d))
    _docker("push", "-q", ref)
    digest = probe_digest(ref)
    _docker("pull", "-q", ref)
    _docker("pull", "-q", f"{parse_image_ref(ref).repository}@{digest}")
    return digest


def _image_id(ref: str) -> str:
    return _docker("image", "inspect", "--format", "{{.Id}}", ref)


def _deploy(paths: BoxPaths, project: str, ref: str, capsys) -> None:
    files = nc.bundle(project, {"app": {"image": ref, "command": nc.SLEEP}},
                      declare={"app": {"user": "1000:1000"}})
    rc, out = nc.deploy(paths, project, files, capsys)
    assert rc == 0, out


def _approve(paths: BoxPaths, project: str, ref: str, digest: str | None) -> None:
    """Write the project's ledger: `app` approved at `digest` (None: an
    empty ledger). The release paths do this once they approve what they run."""
    now = datetime.now(timezone.utc)
    services = {} if digest is None else {"app": Entry(
        ref=ref, repository=parse_image_ref(ref).repository,
        approved=Approval(digest, "deploy", now),
        image_id=_image_id(f"{parse_image_ref(ref).repository}@{digest}"),
        seen=(Seen(digest, now, now),), last_failed=None, verified=None)}
    update_ledger(paths, project, lambda _old: Ledger(project, services, {}))


def _render(paths: BoxPaths, project: str) -> None:
    manifest = yaml.safe_load((paths.project_dir(project) / "manifest.yml").read_text())
    prepare_compose_override(paths, manifest, component="test")


def _running(project: str) -> str:
    return _docker("container", "inspect", "--format", "{{.Image}}", f"{project}-app-1")


def test_two_projects_one_tag_each_runs_its_own_digest(registry, tmp_path, capsys) -> None:
    paths = ic.box_paths(tmp_path / "boxmunge")
    a, b = ic.project_name(), ic.project_name()
    repository = f"{registry}/boxmunge-digest/demo{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:1"
    pushed: list[str] = []
    try:
        d1 = _push(tmp_path, ref, "v1")
        pushed.append(d1)
        _deploy(paths, a, ref, capsys)
        _approve(paths, a, ref, d1)
        _render(paths, a)

        d2 = _push(tmp_path, ref, "v2")       # the tag moves; B deploys on it
        pushed.append(d2)
        _deploy(paths, b, ref, capsys)
        _approve(paths, b, ref, d2)
        _render(paths, b)

        d3 = _push(tmp_path, ref, "v3")       # and moves again under both
        pushed.append(d3)
        assert len({d1, d2, d3}) == 3
        own = {a: _image_id(f"{repository}@{d1}"), b: _image_id(f"{repository}@{d2}")}
        assert _image_id(ref) not in own.values()

        result = restart_projects(paths, refused=())
        assert sorted(result.succeeded) == sorted([a, b]), result
        assert {p: _running(p) for p in (a, b)} == own
        for p, version in ((a, "v1"), (b, "v2")):
            assert nc.compose(paths, p, "exec", "-T", "app", "cat", "/version").strip() \
                == version

        # An overlay generated without B's approval runs the tag: refused,
        # and B keeps running its own digest.
        _approve(paths, b, ref, None)
        _render(paths, b)
        _approve(paths, b, ref, d2)
        with pytest.raises(ComposeRefused, match="not its approved digest"):
            compose_up_checked(paths, b, component="resume", compose_files=FILES)
        assert _running(b) == own[b]
    finally:
        for p in (a, b):
            nc.teardown(paths, p)
        subprocess.run(["docker", "image", "rm", "-f", ref,
                        *(f"{repository}@{d}" for d in pushed)], capture_output=True)
