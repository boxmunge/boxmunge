# SPDX-License-Identifier: Apache-2.0
"""The installed release is rebuilt when its approved base moves, on a real
daemon and a real registry.

A build service's base is pushed again under its tag: the nightly records
the new digest and waits out the cooldown, then builds the installed
release again on exactly that digest (not a newer one pushed meanwhile)
through the deploy path, pulling nothing by tag, and approves it
`how=cooldown`.
"""
from __future__ import annotations

import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge.commands import rebuild_bases as rb
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration import image_identity_cases as ic
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True,
                          timeout=300).stdout.strip()


def _push_base(tmp_path: Path, ref: str, version: str) -> str:
    """Push a base whose /base-version says `version` as `ref`; returns the
    digest the registry serves for it. The local tag is removed, as on a
    box that never pulled it."""
    d = tmp_path / f"base-{version}-{uuid.uuid4().hex[:6]}"
    d.mkdir()
    (d / "Dockerfile").write_text(f"FROM {nc.BUSYBOX}\nRUN echo {version} > /base-version\n")
    _docker("build", "-q", "--provenance=false", "--sbom=false", "-t", ref, str(d))
    _docker("push", "-q", ref)
    _docker("image", "rm", ref)
    return probe_digest(ref)


def _seen(paths, project: str) -> str:
    return nc.compose(paths, project, "exec", "-T", "app", "cat", "/seen").strip()


def _night(paths, project: str) -> list[str]:
    target = UpdateTarget(name=project, project_dir=paths.project_dir(project),
                          compose_files=["compose.yml", "compose.boxmunge.yml"],
                          strategy="leave_broken", has_backup=False, cooldown_hours=24)
    with patch("boxmunge.commands.deploy.caddy_reload"):
        return rb.rebuild_moved_bases(paths, target,
                                      until=rb._now() + timedelta(hours=3))


def test_moved_base_soaks_then_the_installed_release_is_rebuilt_on_it(
        registry, tmp_path, monkeypatch, capsys) -> None:
    paths = ic.box_paths(tmp_path / "boxmunge")
    project = ic.project_name()
    ref = f"{registry}/boxmunge-rebuild/base{uuid.uuid4().hex[:8]}:1"
    d1 = _push_base(tmp_path, ref, "v1")
    files = nc.bundle(project, {"app": {"build": ".", "command": nc.SLEEP}},
                      declare={"app": {"user": "1000:1000"}},
                      files={"Dockerfile": f"FROM {ref}\nRUN cat /base-version > /seen\n"})
    try:
        rc, out = nc.deploy(paths, project, files, capsys)
        assert rc == 0, out
        assert _seen(paths, project) == "v1"
        assert read_ledger(paths, project).bases["app"][ref].approved.digest == d1

        d2 = _push_base(tmp_path, ref, "v2")
        lines = _night(paths, project)
        assert any("soaking" in line for line in lines), lines
        assert _seen(paths, project) == "v1"
        base = read_ledger(paths, project).bases["app"][ref]
        assert base.approved.digest == d1 and base.seen[-1].digest == d2

        # A day on, the tag still names v2: it stayed published through its
        # cooldown, so it applies (a tag that had moved on would apply nothing).
        tomorrow = datetime.now(timezone.utc) + timedelta(hours=24)
        monkeypatch.setattr(rb, "_now", lambda: tomorrow)
        lines = _night(paths, project)
        out = capsys.readouterr()
        assert any("rebuilt on app FROM" in line for line in lines), (lines, out.err)
        assert _seen(paths, project) == "v2"
        approved = read_ledger(paths, project).bases["app"][ref].approved
        assert (approved.digest, approved.how) == (d2, "cooldown")
    finally:
        nc.teardown(paths, project)
