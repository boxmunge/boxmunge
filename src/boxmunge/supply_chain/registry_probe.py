# SPDX-License-Identifier: Apache-2.0
"""Ask a registry which digest a reference names now, without pulling it.

`docker buildx imagetools inspect --raw` reads the top-level manifest (or
index) from the registry, one request, and nothing is written to the local
image store; the digest is the sha256 of exactly those bytes. (Any
`--format` makes imagetools also fetch every platform manifest, config and
attestation, dozens of requests that Docker Hub's pull rate limit counts.) It runs
as the invoking user, so a private registry is reached with that user's
docker credentials. Any failure (the registry unreachable, rate-limited, the
tag missing, a timeout, the docker CLI missing, output that is not a digest) raises ProbeError: a
probe never falls back to a pull or to the local image.

image_probe is unrelated: it reads file owners inside a local image.
"""
from __future__ import annotations

import hashlib
import json

from boxmunge import docker_run
from boxmunge.docker_run import DockerError
from boxmunge.printable_text import one_line
from boxmunge.supply_chain.refs import parse_image_ref

PROBE_TIMEOUT_SECONDS = 60
_STDERR_KEPT = 500
_MESSAGE_KEPT = 800


class ProbeError(Exception):
    """The registry did not say which digest a reference names. Its text
    is one printable line: it relays the registry's own words, which reach
    the operator's terminal and nightly push (printable_text)."""

    def __init__(self, message: str) -> None:
        super().__init__(one_line(message, _MESSAGE_KEPT))


def probe_digest(ref: str, *, timeout: int = PROBE_TIMEOUT_SECONDS) -> str:
    """`sha256:<64 hex>` of the manifest or index the registry serves for
    `ref`. Raises ValueError for a reference that does not parse (nothing is
    run), ProbeError when the registry does not answer with a digest."""
    parse_image_ref(ref)
    cmd = ["docker", "buildx", "imagetools", "inspect", "--raw", ref]
    try:
        result = docker_run.run(cmd, capture=True, check=False, timeout=timeout, text=False)
    except (DockerError, OSError) as e:
        raise ProbeError(f"registry probe of {ref} failed: {e}") from e
    if result.returncode != 0:
        stderr = (result.stderr or b"").decode("utf-8", "replace").strip()[:_STDERR_KEPT]
        raise ProbeError(f"registry probe of {ref} failed (exit {result.returncode}): "
                         f"{stderr or '(no stderr output)'}")
    return _digest(ref, result.stdout or b"")


def _digest(ref: str, stdout: bytes) -> str:
    """The digest of the manifest or index `stdout` holds: the sha256 of the
    bytes the registry sent (imagetools prints them unchanged)."""
    shown = stdout.decode("utf-8", "replace").strip()[:_STDERR_KEPT]
    try:
        manifest = json.loads(stdout)
    except ValueError:  # not JSON, or not in a JSON encoding
        raise ProbeError(f"registry probe of {ref}: output is not JSON: {shown!r}") from None
    if not isinstance(manifest, dict) or not isinstance(manifest.get("mediaType", ""), str) \
            or not isinstance(manifest.get("schemaVersion"), int):
        raise ProbeError(f"registry probe of {ref}: not a manifest or index: {shown!r}")
    return "sha256:" + hashlib.sha256(stdout).hexdigest()
