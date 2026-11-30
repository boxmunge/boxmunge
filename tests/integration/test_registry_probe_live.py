# SPDX-License-Identifier: Apache-2.0
"""The registry probe against a real registry: it reports the digest the
registry serves for a tag, follows the tag when it moves, and pulls nothing."""
from __future__ import annotations

import hashlib
import json
import subprocess
import time
import urllib.request
import uuid
from pathlib import Path

import pytest

from boxmunge.supply_chain.refs import repo_digest_for
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration.conftest import _random_port, skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

_ALPINE = "alpine:3.20"
_REGISTRY = "registry:2"


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          check=True).stdout.strip()


@pytest.fixture(scope="module")
def registry():
    """A throwaway registry on a random high local port; yields its host:port."""
    name = f"bmprobe-registry-{uuid.uuid4().hex[:8]}"
    port = _random_port()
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
    # No attestations: a build that adds them pushes an index, not one manifest.
    _docker("build", "-q", "--provenance=false", "--sbom=false", "-t", ref, str(d))
    _docker("push", "-q", ref)
    digests = _docker("image", "inspect", "-f", "{{json .RepoDigests}}", ref)
    digest = repo_digest_for(repository, json.loads(digests))
    assert digest is not None, f"the push recorded no digest for {repository}: {digests}"
    _docker("image", "rm", ref)
    return digest


_MANIFESTS = {"application/vnd.oci.image.manifest.v1+json",
              "application/vnd.docker.distribution.manifest.v2+json"}


def _raw(ref: str) -> tuple[bytes, dict]:
    """The raw manifest or index the registry serves for `ref`, as bytes and parsed."""
    raw = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--raw", ref],
                         capture_output=True, check=True).stdout
    return raw, json.loads(raw)


def _local(ref: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", ref],
                          capture_output=True).returncode == 0


def test_probe_returns_pushed_digest_without_pulling(registry, tmp_path) -> None:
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


def test_probe_returns_the_index_digest_not_the_manifests_it_lists(registry, tmp_path) -> None:
    repository = f"{registry}/boxmunge-probe/idx{uuid.uuid4().hex[:8]}"
    first = _push(tmp_path, repository, f"{repository}:one", "v1")
    second = _push(tmp_path, repository, f"{repository}:two", "v2")
    # Two sources: an index on every engine (one source may only be re-tagged).
    for tag, digest in (("one", first), ("two", second)):
        media = _raw(f"{repository}:{tag}")[1]["mediaType"]
        assert media in _MANIFESTS, (
            f"{repository}:{tag} ({digest}) was pushed as {media}, not one image manifest: "
            "the build added attestations despite --provenance=false --sbom=false")
    _docker("buildx", "imagetools", "create", "-t", f"{repository}:multi",
            f"{repository}@{first}", f"{repository}@{second}")
    raw, listed = _raw(f"{repository}:multi")
    assert listed["mediaType"] in {"application/vnd.oci.image.index.v1+json",
                                   "application/vnd.docker.distribution.manifest.list.v2+json"}
    assert {m["digest"] for m in listed["manifests"]} == {first, second}
    index = probe_digest(f"{repository}:multi")
    assert index == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert index not in {first, second}
    assert not _local(f"{repository}:multi")
