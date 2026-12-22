# SPDX-License-Identifier: Apache-2.0
"""The identity service's proxy token, minted by host_setup.ensure_token, read
through real bind mounts by real processes: Caddy (its container's root with
cap_drop ALL + NET_BIND_SERVICE, as caddy/compose.yml runs it) and front
(64101:64100, no capabilities) read it; deploy gets EACCES.

Docker-backed and root-only (the mint chowns to the mapped ids): it runs at
the VM gate, not on a workstation. On a remapped daemon set
BOXMUNGE_TEST_USERNS_OFFSET to the box's offset.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from boxmunge.identity import host_paths
from boxmunge.identity.host_setup import Mapped, ensure_token
from boxmunge.paths import BoxPaths
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker,
              pytest.mark.skipif(os.geteuid() != 0, reason="the mint chowns to the mapped ids: root only")]

REPO = Path(__file__).resolve().parents[2]
DEPLOY = (1000, 1000)


def _caddy_image() -> str:
    text = (REPO / "caddy" / "floor" / "compose.yml").read_text()
    return re.search(r'image: "([^"]+)"', text).group(1)


def _read(mount: str, target: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", *args,
                           "-v", f"{mount}:{target}:ro", "--entrypoint", "cat", _caddy_image(),
                           f"{target}/proxy-token"], capture_output=True, text=True, timeout=120)


def test_caddy_and_front_read_the_token_and_deploy_gets_eacces(tmp_path):
    offset = int(os.environ.get("BOXMUNGE_TEST_USERNS_OFFSET", "0"))
    paths = BoxPaths(root=tmp_path / "bm")
    paths.caddy.mkdir(parents=True)
    os.chown(tmp_path, 0, 0)
    os.chmod(tmp_path, 0o755)
    os.chown(paths.root, 0, 0)
    os.chmod(paths.root, 0o755)
    os.chown(paths.caddy, 0, DEPLOY[1])
    os.chmod(paths.caddy, 0o750)
    assert ensure_token(paths, Mapped(offset), deploy=lambda: (DEPLOY[0], frozenset({DEPLOY[1]})))
    token = host_paths.token_file(paths).read_text()
    idp = str(host_paths.token_dir(paths))

    caddy = _read(idp, "/etc/caddy/idp", "--cap-add", "NET_BIND_SERVICE")
    assert caddy.returncode == 0 and caddy.stdout == token, caddy.stderr

    front = _read(idp, "/etc/tungstenn", "--user", "64101:64100")
    assert front.returncode == 0 and front.stdout == token, front.stderr

    # deploy, a host user: reaches caddy/ (its group) and idp/ (the search bit), cannot read the file.
    deploy = subprocess.run(["cat", str(host_paths.token_file(paths))], user=DEPLOY[0], group=DEPLOY[1],
                            extra_groups=[], capture_output=True, text=True, timeout=30)
    assert deploy.returncode != 0 and "Permission denied" in deploy.stderr
    listing = subprocess.run(["ls", idp], user=DEPLOY[0], group=DEPLOY[1], extra_groups=[],
                             capture_output=True, text=True, timeout=30)
    assert listing.returncode != 0
