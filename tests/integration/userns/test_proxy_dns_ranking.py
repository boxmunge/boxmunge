# SPDX-License-Identifier: Apache-2.0
"""On a real daemon (each Engine in the dind matrix), the networks the overlay
gives routed services keep a bare service name inside its own project: two
projects that both route `api` on boxmunge-proxy each resolve `api` to their
own service, while the aliases on the shared network still resolve."""
from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest
import yaml

from boxmunge.compose import generate_compose_override
from tests.integration.userns.conftest import USERNS_DIND
from tests.integration.userns.dockerd import BUSYBOX

pytestmark = USERNS_DIND
SLEEP = ["sh", "-c", "trap 'exit 0' TERM; sleep 86400 & wait"]


def _compose(project: str, where: Path) -> Path:
    """compose.yml with the overlay's networks for routed `web` and `api`;
    the project name sorts after boxmunge-proxy, so without the ranking the
    shared network would be asked first."""
    manifest = {"project": project, "services": {
        name: {"routes": [{"host": f"{name}.{project}.example"}]} for name in ("web", "api")}}
    user = {"services": {name: {"image": BUSYBOX} for name in ("web", "api")}}
    overlay = yaml.safe_load(generate_compose_override(manifest, user_compose=user))
    doc = {"services": {name: {"image": BUSYBOX, "command": SLEEP,
                               "networks": overlay["services"][name]["networks"]}
                        for name in ("web", "api")},
           "networks": overlay["networks"]}
    path = where / f"{project}.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def _addresses(container: str, name: str) -> set[str]:
    out = subprocess.run(["docker", "exec", container, "nslookup", name, "127.0.0.11"],
                         capture_output=True, text=True, check=False).stdout
    return {line.split()[-1] for line in out.splitlines()
            if line.startswith("Address") and "127.0.0.11" not in line}


def _ips(container: str) -> dict[str, str]:
    out = subprocess.run(["docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings."
                          "Networks}}{{$k}}={{$v.IPAddress}} {{end}}", container],
                         capture_output=True, text=True, check=True).stdout
    return dict(pair.split("=", 1) for pair in out.split())


@pytest.fixture
def projects(remapped_daemon, tmp_path: Path):
    subprocess.run(["docker", "network", "create", "boxmunge-proxy"], capture_output=True)
    tag = uuid.uuid4().hex[:6]
    names = [f"zz{tag}a", f"zz{tag}b"]
    files = {n: _compose(n, tmp_path) for n in names}
    try:
        for name, path in files.items():
            subprocess.run(["docker", "compose", "-p", name, "-f", str(path), "up", "-d"],
                           check=True, capture_output=True)
        yield names
    finally:
        for name, path in files.items():
            subprocess.run(["docker", "compose", "-p", name, "-f", str(path), "down", "-t", "1"],
                           capture_output=True)
        subprocess.run(["docker", "network", "rm", "boxmunge-proxy"], capture_output=True)


def test_a_bare_service_name_resolves_inside_its_own_project(projects) -> None:
    a, b = projects
    own = _ips(f"{a}-api-1")[f"{a}_default"]
    assert _addresses(f"{a}-web-1", "api") == {own}
    other_alias = _ips(f"{b}-api-1")["boxmunge-proxy"]
    assert _addresses(f"{a}-web-1", f"{b}-api") == {other_alias}
