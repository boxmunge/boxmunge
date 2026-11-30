# SPDX-License-Identifier: Apache-2.0
"""Real Compose, real Caddy: the seed's caddy/compose.override.yml is what
Caddy runs (supply_chain.caddy_digest).

A box upgraded from a release that started Caddy from its tag is seeded,
started as install.sh starts it (`-f compose.yml -f compose.override.yml`)
and then runs the approved digest. A `docker compose` call that names no
file, as the Python callers in the Caddy dir make, gets the override merged
by Compose itself.

The box's own caddy/compose.yml is used as shipped, plus one test-only file
that frees the host ports, the fixed container name and the external
network, so the test can run beside anything else on the daemon.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.caddy_digest import COMPOSE_FILES, seed
from boxmunge.supply_chain.ledger import read_ledger
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
FLOOR = REPO / "caddy" / "floor" / "compose.yml"
FLOOR_REF = yaml.safe_load(FLOOR.read_text())["services"]["caddy"]["image"]
DIGEST = FLOOR_REF.split("@")[1]
CADDYFILE = '{\n\tauto_https off\n}\n\n' + ':8080 {\n\trespond "ok"\n}\n'


def _compose(box: BoxPaths, project: str, *args: str, files: tuple[str, ...] | None,
             check: bool = True) -> subprocess.CompletedProcess:
    named = [a for f in (files or ()) for a in ("-f", f)]
    return subprocess.run(["docker", "compose", "-p", project, *named, *args],
                          cwd=box.caddy, capture_output=True, text=True, timeout=300,
                          check=check)


def _inspect(name: str, fmt: str) -> str:
    return subprocess.run(["docker", "inspect", "--format", fmt, name], capture_output=True,
                          text=True, check=True, timeout=30).stdout.strip()


@pytest.fixture
def box(tmp_path: Path):
    paths = BoxPaths(root=tmp_path / "boxmunge")
    paths.caddy.mkdir(parents=True)
    shutil.copy(REPO / "caddy" / "compose.yml", paths.caddy / "compose.yml")
    shutil.copytree(REPO / "caddy" / "maintenance", paths.caddy / "maintenance")
    (paths.caddy / "sites").mkdir()
    (paths.caddy / "Caddyfile").write_text(CADDYFILE)
    project = f"bmtest-caddy-{uuid.uuid4().hex[:8]}"
    test_only = tmp_path / "test-only.yml"
    test_only.write_text(
        f"services:\n  caddy:\n    container_name: {project}\n"
        "    ports: !reset []\n    networks: !reset []\n")
    yield paths, project, str(test_only)
    _compose(paths, project, "down", "-v", "--remove-orphans",
             files=(*COMPOSE_FILES, str(test_only)), check=False)


def _wait_running(name: str) -> None:
    deadline = time.monotonic() + 60
    while _inspect(name, "{{.State.Running}}") != "true":
        if time.monotonic() > deadline:
            pytest.fail(f"{name} did not start: {_inspect(name, '{{json .State}}')}")
        time.sleep(1)


def test_an_upgraded_caddy_moves_from_its_tag_to_the_approved_digest(box) -> None:
    paths, project, test_only = box
    _compose(paths, project, "up", "-d", files=("compose.yml", test_only))
    _wait_running(project)
    assert _inspect(project, "{{.Config.Image}}") == "caddy:2-alpine"

    seed(paths, FLOOR, datetime.now(timezone.utc))
    assert read_ledger(paths, "caddy").services["caddy"].approved.digest == DIGEST

    _compose(paths, project, "up", "-d", files=(*COMPOSE_FILES, test_only))
    _wait_running(project)
    assert _inspect(project, "{{.Config.Image}}") == f"docker.io/library/caddy@{DIGEST}"
    pulled = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}",
         _inspect(project, "{{.Image}}")], capture_output=True, text=True, check=True).stdout
    assert f"caddy@{DIGEST}" in pulled  # the image it runs is that digest
    # As caddy_reload and doctor call it: no -f, the override merged by Compose.
    validated = _compose(paths, project, "exec", "-T", "caddy", "caddy", "validate",
                         "--config", "/etc/caddy/Caddyfile", files=None, check=False)
    assert validated.returncode == 0, validated.stderr


def test_compose_merges_the_override_when_no_file_is_named(box) -> None:
    """caddy_status, doctor and caddy_reload name no file: Compose's default
    is compose.yml with compose.override.yml merged over it."""
    paths, project, _ = box
    seed(paths, FLOOR, datetime.now(timezone.utc))
    for files in (None, COMPOSE_FILES):
        model = json.loads(_compose(paths, project, "config", "--format", "json",
                                    files=files).stdout)
        assert model["services"]["caddy"]["image"] == f"docker.io/library/caddy@{DIGEST}"
    model = json.loads(_compose(paths, project, "config", "--format", "json",
                                files=("compose.yml",)).stdout)
    assert model["services"]["caddy"]["image"] == "caddy:2-alpine"  # what -f alone would run
