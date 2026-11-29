# SPDX-License-Identifier: Apache-2.0
"""The registry probe against a real registry: it reports the digest the
registry serves for a tag, follows the tag when it moves, and pulls nothing."""
from __future__ import annotations

import json
import random
import socket
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

import pytest

from boxmunge.supply_chain.refs import repo_digest_for
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

_ALPINE = "alpine:3.20"
_REGISTRY = "registry:2"


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def _free_port() -> int:
    # Outside the ephemeral range: Docker Desktop's daemon cannot reach a
    # registry published on one of those through localhost.
    start = random.Random().randrange(20000, 29000)
    for port in range(start, start + 200):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    pytest.fail(f"no free port in {start}-{start + 199}")


@pytest.fixture(scope="module")
def registry():
    """A throwaway registry on a random high local port; yields its host:port."""
    _docker("pull", "-q", _REGISTRY)
    name = f"bmprobe-registry-{uuid.uuid4().hex[:8]}"
    port = _free_port()
    _docker("run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5000", _REGISTRY)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=1)
                break
            except OSError:
                time.sleep(0.2)
        else:
            pytest.fail("the test registry did not come up")
        yield f"localhost:{port}"
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def _push(tmp_path: Path, repository: str, ref: str, version: str) -> str:
    """Build an image that says `version`, push it as `ref`, drop it from the
    local store; returns the digest the registry recorded."""
    d = tmp_path / version
    d.mkdir()
    (d / "Dockerfile").write_text(f"FROM {_ALPINE}\nRUN echo {version} > /version\n")
    _docker("build", "-q", "-t", ref, str(d))
    _docker("push", "-q", ref)
    digests = _docker("image", "inspect", "-f", "{{json .RepoDigests}}", ref)
    digest = repo_digest_for(repository, json.loads(digests))
    assert digest is not None, f"the push recorded no digest for {repository}: {digests}"
    _docker("image", "rm", ref)
    return digest


def _local(ref: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", ref],
                          capture_output=True).returncode == 0


def test_probe_returns_pushed_digest_without_pulling(registry, tmp_path) -> None:
    _docker("pull", "-q", _ALPINE)
    repository = f"{registry}/boxmunge-probe/app{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:latest"
    first = _push(tmp_path, repository, ref, "v1")
    assert probe_digest(ref) == first
    assert not _local(ref), "the probe pulled the image"

    second = _push(tmp_path, repository, ref, "v2")
    assert second != first
    assert probe_digest(ref) == second
    assert not _local(ref), "the probe pulled the image"
    assert not _local(f"{repository}@{second}")
