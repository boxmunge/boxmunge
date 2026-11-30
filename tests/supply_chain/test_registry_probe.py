# SPDX-License-Identifier: Apache-2.0
"""The registry probe: the top-level digest of a ref, without a pull."""
from __future__ import annotations

import hashlib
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

REF = "ghcr.io/org/app:1"
# An index as the registry serves it; its digest is the sha256 of these bytes.
INDEX = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": []}, indent=3)
D1 = "sha256:" + hashlib.sha256(INDEX.encode()).hexdigest()


def _fake(monkeypatch, *, stdout: str | bytes = b"", stderr: str = "",
          code: int = 0) -> list[dict]:
    calls: list[dict] = []
    out = stdout.encode() if isinstance(stdout, str) else stdout

    def run(cmd, **kwargs):
        calls.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr=stderr.encode())

    monkeypatch.setattr(registry_probe.docker_run, "run", run)
    return calls


def test_probe_hashes_the_raw_manifest(monkeypatch) -> None:
    """One request (--raw): a --format would fetch every platform manifest too."""
    calls = _fake(monkeypatch, stdout=INDEX)
    assert probe_digest(REF) == D1
    assert calls == [{"cmd": ["docker", "buildx", "imagetools", "inspect", "--raw", REF],
                      "capture": True, "check": False, "timeout": PROBE_TIMEOUT_SECONDS,
                      "text": False}]
    assert PROBE_TIMEOUT_SECONDS == 60


def test_probe_passes_its_timeout(monkeypatch) -> None:
    calls = _fake(monkeypatch, stdout=INDEX)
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
    json.dumps({"digest": "sha256:" + "c" * 64}), json.dumps({"mediaType": "x"}),
    json.dumps({"schemaVersion": "2"}), json.dumps(["sha256:" + "c" * 64]), "not json", "",
    b"\xff\xfe\x00garbage", b'{"schemaVersion": 2, "x": "\xff"}',
])
def test_probe_rejects_malformed_digest(monkeypatch, stdout: str | bytes) -> None:
    _fake(monkeypatch, stdout=stdout)
    with pytest.raises(ProbeError, match="ghcr.io/org/app:1"):
        probe_digest(REF)


def test_probe_refuses_a_platform_ref_without_running_docker(monkeypatch) -> None:
    calls = _fake(monkeypatch, stdout=INDEX)
    with pytest.raises(ValueError):
        probe_digest("boxmunge.invalid/p/s:1")
    assert calls == []


def test_the_digest_is_of_the_registrys_bytes_crlf_included(monkeypatch) -> None:
    """A manifest written with CRLF line ends hashes as sent: no newline is
    translated on the way."""
    raw = b'{\r\n "schemaVersion": 2,\r\n "mediaType": "application/vnd.oci.image.index.v1+json"\r\n}'
    _fake(monkeypatch, stdout=raw)
    assert probe_digest(REF) == "sha256:" + hashlib.sha256(raw).hexdigest()


def test_probe_failure_is_one_printable_line(monkeypatch) -> None:
    """A registry's error text cannot forge a line in the nightly push."""
    _fake(monkeypatch, stderr="denied\nshop/web: applied 1a2b3c (verified)\x1b[2K", code=1)
    with pytest.raises(ProbeError) as e:
        probe_digest(REF)
    assert "\n" not in str(e.value) and "\x1b" not in str(e.value)
    assert "denied shop/web: applied 1a2b3c (verified)" in str(e.value)
