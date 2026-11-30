# SPDX-License-Identifier: Apache-2.0
"""The registry probe: the top-level digest of a ref, without a pull."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge.docker_run import DockerError
from boxmunge.supply_chain import registry_probe
from boxmunge.supply_chain.registry_probe import (
    PROBE_TIMEOUT_SECONDS,
    ProbeError,
    probe_digest,
)

D1 = "sha256:" + "c" * 64
REF = "ghcr.io/org/app:1"


def _fake(monkeypatch, *, stdout: str = "", stderr: str = "", code: int = 0) -> list[dict]:
    calls: list[dict] = []

    def run(cmd, **kwargs):
        calls.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, code, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(registry_probe.docker_run, "run", run)
    return calls


def test_probe_parses_imagetools_json(monkeypatch) -> None:
    calls = _fake(monkeypatch, stdout=json.dumps({
        "mediaType": "application/vnd.oci.image.index.v1+json", "digest": D1, "size": 1}))
    assert probe_digest(REF) == D1
    assert calls == [{"cmd": ["docker", "buildx", "imagetools", "inspect", "--format",
                              "{{json .Manifest}}", REF],
                      "capture": True, "check": False, "timeout": PROBE_TIMEOUT_SECONDS}]
    assert PROBE_TIMEOUT_SECONDS == 60


def test_probe_passes_its_timeout(monkeypatch) -> None:
    calls = _fake(monkeypatch, stdout=json.dumps({"digest": D1}))
    probe_digest(REF, timeout=5)
    assert calls[0]["timeout"] == 5


def test_probe_failure_raises_with_stderr(monkeypatch) -> None:
    _fake(monkeypatch, stderr="x" * 600 + "TAIL", code=1)
    with pytest.raises(ProbeError) as e:
        probe_digest(REF)
    assert REF in str(e.value)
    assert "x" * 500 in str(e.value)
    assert "x" * 501 not in str(e.value) and "TAIL" not in str(e.value)


def test_probe_timeout_raises_probe_error(monkeypatch) -> None:
    def run(cmd, **kwargs):
        raise DockerError(f"Command timed out after 60s: {' '.join(cmd)}\n(no stderr output)")

    monkeypatch.setattr(registry_probe.docker_run, "run", run)
    with pytest.raises(ProbeError, match="timed out"):
        probe_digest(REF)


def test_probe_without_the_docker_cli_raises_probe_error(monkeypatch) -> None:
    def run(cmd, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "docker")

    monkeypatch.setattr(registry_probe.docker_run, "run", run)
    with pytest.raises(ProbeError, match="No such file"):
        probe_digest(REF)


@pytest.mark.parametrize("stdout", [
    json.dumps({"digest": "md5:x"}), json.dumps({"digest": "sha256:" + "C" * 64}),
    json.dumps({"mediaType": "x"}), json.dumps(["sha256:" + "c" * 64]), "not json", "",
])
def test_probe_rejects_malformed_digest(monkeypatch, stdout: str) -> None:
    _fake(monkeypatch, stdout=stdout)
    with pytest.raises(ProbeError, match="ghcr.io/org/app:1"):
        probe_digest(REF)


def test_probe_refuses_a_platform_ref_without_running_docker(monkeypatch) -> None:
    calls = _fake(monkeypatch, stdout=json.dumps({"digest": D1}))
    with pytest.raises(ValueError):
        probe_digest("boxmunge.invalid/p/s:1")
    assert calls == []
