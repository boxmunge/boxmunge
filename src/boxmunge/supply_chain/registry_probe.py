# SPDX-License-Identifier: Apache-2.0
"""Ask a registry which digest a reference names now, without pulling it.

`docker buildx imagetools inspect` reads the top-level manifest (or index)
from the registry and nothing is written to the local image store. It runs
as the invoking user, so a private registry is reached with that user's
docker credentials. Any failure (the registry unreachable, rate-limited, the
tag missing, a timeout, the docker CLI missing, output that is not a digest) raises ProbeError: a
probe never falls back to a pull or to the local image.

image_probe is unrelated: it reads file owners inside a local image.
"""
from __future__ import annotations

import json

from boxmunge import docker_run
from boxmunge.docker_run import DockerError
from boxmunge.supply_chain.refs import DIGEST_RE, parse_image_ref

PROBE_TIMEOUT_SECONDS = 60
_STDERR_KEPT = 500


class ProbeError(Exception):
    """The registry did not say which digest a reference names."""


def probe_digest(ref: str, *, timeout: int = PROBE_TIMEOUT_SECONDS) -> str:
    """`sha256:<64 hex>` of the manifest or index the registry serves for
    `ref`. Raises ValueError for a reference that does not parse (nothing is
    run), ProbeError when the registry does not answer with a digest."""
    parse_image_ref(ref)
    cmd = ["docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", ref]
    try:
        result = docker_run.run(cmd, capture=True, check=False, timeout=timeout)
    except (DockerError, OSError) as e:
        raise ProbeError(f"registry probe of {ref} failed: {e}") from e
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()[:_STDERR_KEPT]
        raise ProbeError(f"registry probe of {ref} failed (exit {result.returncode}): "
                         f"{stderr or '(no stderr output)'}")
    return _digest(ref, result.stdout or "")


def _digest(ref: str, stdout: str) -> str:
    try:
        manifest = json.loads(stdout)
    except json.JSONDecodeError:
        raise ProbeError(f"registry probe of {ref}: output is not JSON: "
                         f"{stdout.strip()[:_STDERR_KEPT]!r}") from None
    digest = manifest.get("digest") if isinstance(manifest, dict) else None
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise ProbeError(f"registry probe of {ref}: no sha256 digest in "
                         f"{stdout.strip()[:_STDERR_KEPT]!r}")
    return digest
