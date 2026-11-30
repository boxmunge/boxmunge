# SPDX-License-Identifier: Apache-2.0
"""Whether a local image's repo digest identifies a registry image.

On Docker's classic image store, RepoDigests holds only digests a registry
served: a pull records one, and a build or `docker load` records none. On
the containerd image store (`io.containerd.snapshotter`), Docker fills
RepoDigests for a locally built or loaded image too, with the digest of a
local index that no registry serves. There, a repo digest identifies the
image only when the registry serves that very digest: a probe of
`<repository>@<digest>` reads the manifest it names, and the sha256 of what
comes back is the digest asked for.

`store_kind` asks `docker info` once per process (the store is the
daemon's, and changes only with a daemon reconfiguration and restart).
Docker that cannot be asked, or answers in a shape that is not understood,
raises DockerError: the store is never guessed.
"""
from __future__ import annotations

import functools
import json
from collections.abc import Callable, Iterable
from typing import Literal

from boxmunge import docker_run
from boxmunge.docker_run import DockerError
from boxmunge.supply_chain.refs import repo_digest_for
from boxmunge.supply_chain.registry_probe import ProbeError

StoreKind = Literal["classic", "containerd"]
Probe = Callable[[str], str]
_SNAPSHOTTER = "io.containerd.snapshotter"


@functools.cache
def store_kind() -> StoreKind:
    """The daemon's image store. Raises DockerError."""
    cmd = ["docker", "info", "--format", "{{json .DriverStatus}}"]
    out = docker_run.run(cmd, capture=True).stdout.strip()
    try:
        status = json.loads(out)
    except ValueError:
        raise DockerError(f"docker info printed {out!r} for DriverStatus, not JSON") from None
    if not isinstance(status, list) or not all(
            isinstance(row, list) and all(isinstance(v, str) for v in row) for row in status):
        raise DockerError(f"docker info reports DriverStatus {status!r}, not a list of "
                          f"string pairs")
    return "containerd" if any(_SNAPSHOTTER in v for row in status for v in row) else "classic"


class Unconfirmed(Exception):
    """A repo digest the registry did not confirm (containerd store)."""


def registry_identified(repository: str, repo_digests: Iterable[str], *,
                        approved: str | None = None,
                        preferred: frozenset[str] = frozenset(),
                        probe: Probe | None) -> str | None:
    """The registry digest a local image is, for `repository`, or None when
    it cannot be said without the network (`probe` None on the containerd
    store) or the image records none. On the containerd store, `probe`
    confirms the candidate: Unconfirmed when the registry does not serve
    it (another digest back, or a probe failure, named). Raises ValueError
    for several candidates and nothing to choose (refs.repo_digest_for),
    DockerError when Docker cannot say which store it uses."""
    digest = repo_digest_for(repository, repo_digests, approved=approved, preferred=preferred)
    if digest is None or store_kind() == "classic":
        return digest
    if probe is None:
        return None
    ref = f"{repository}@{digest}"
    try:
        served = probe(ref)
    except ProbeError as e:
        raise Unconfirmed(f"the registry did not confirm {ref}: {e}") from e
    if served != digest:
        raise Unconfirmed(f"the registry serves {served} for {ref}, not that digest (a "
                          f"local index digest the containerd image store recorded)")
    return digest
