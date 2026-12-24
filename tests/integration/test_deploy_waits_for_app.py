# SPDX-License-Identifier: Apache-2.0
"""A real deploy of an app that is ready only a few seconds after it starts:
the deploy waits for its healthcheck and the smoke test then passes."""
from __future__ import annotations

import uuid

import pytest
import yaml

from tests.integration import image_identity_cases as ic
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

SMOKE = "#!/bin/sh\n[ -e /tmp/ready ] || { echo 'app not ready' >&2; exit 1; }\n"
APP = {
    "image": nc.BUSYBOX, "tmpfs": ["/tmp"],
    "command": ["sh", "-c", "sleep 6; touch /tmp/ready; exec sleep infinity"],
    "healthcheck": {"test": ["CMD-SHELL", "test -e /tmp/ready"], "interval": "2s",
                    "timeout": "1s", "retries": 3, "start_period": "30s",
                    "start_interval": "1s"},
}


def test_deploy_waits_for_the_healthcheck_then_the_smoke_passes(tmp_path, capsys) -> None:
    paths = ic.box_paths(tmp_path / "boxmunge")
    project = f"bmready{uuid.uuid4().hex[:8]}"
    files = nc.bundle(project, {"app": APP}, files={"boxmunge-scripts/smoke.sh": SMOKE})
    manifest = yaml.safe_load(files["manifest.yml"])
    manifest["services"]["app"] = {
        "internal": True, "writable": {"external": True}, "security": nc.IMAGE,
        "smoke": "boxmunge-scripts/smoke.sh"}
    files["manifest.yml"] = yaml.safe_dump(manifest)
    try:
        rc, out = nc.deploy(paths, project, files, capsys)
    finally:
        nc.teardown(paths, project)
    assert rc == 0, out
    assert "Waiting for app to start..." in out
    assert "Ready after" in out
    assert "Smoke tests passed." in out
    assert "Running the smoke test anyway" not in out and "was not healthy" not in out
