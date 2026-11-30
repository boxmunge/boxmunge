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
Docker that cannot be asked, or answers in a shape that is not `docker
info`'s, raises DockerError.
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
from boxmunge.userns.offset import driver_type

StoreKind = Literal["classic", "containerd"]
Probe = Callable[[str], str]
_SNAPSHOTTER = "io.containerd.snapshotter"


@functools.cache
def store_kind() -> StoreKind:
    """The daemon's image store: containerd when the storage driver's type
    (userns.offset.driver_type) names the containerd snapshotter, which
    that store always reports; classic otherwise (a graph driver reports
    none, or an empty or null DriverStatus). Raises DockerError when Docker
    cannot be asked or answers in a shape that is not `docker info`'s."""
    cmd = ["docker", "info", "--format", "{{json .}}"]
    out = docker_run.run(cmd, capture=True).stdout.strip()
    try:
        info = json.loads(out)
        kind = driver_type(info) if isinstance(info, dict) else None
    except (ValueError, TypeError):
        kind = None
    if not isinstance(kind, str):
        raise DockerError(f"docker info printed {out[:200]!r}, which does not say the "
                          f"storage driver's type")
    return "containerd" if _SNAPSHOTTER in kind else "classic"


class Unconfirmed(Exception):
    """A repo digest the registry did not confirm (containerd store).
    `failed`: the registry could not be asked (network, rate limit,
    credentials), as opposed to answering with another digest."""

    def __init__(self, message: str, *, failed: bool) -> None:
        super().__init__(message)
        self.failed = failed


def registry_identified(repository: str, repo_digests: Iterable[str], *,
                        approved: str | None = None,
                        preferred: frozenset[str] = frozenset(),
                        known: str | None = None,
                        probe: Probe | None) -> str | None:
    """The registry digest a local image is, for `repository`, or None when
    it cannot be said without the network (`probe` None on the containerd
    store) or the image records none. On the containerd store, `probe`
    confirms the candidate, unless it is `known`: a digest the box already
    confirmed for this very image (the ledger approves it with this image
    ID), which an offline redeploy must not need the registry for.
    Unconfirmed when the registry does not serve the candidate, or cannot
    be asked. Raises ValueError for several candidates and nothing to
    choose (refs.repo_digest_for), DockerError when Docker cannot say which
    store it uses."""
    digest = repo_digest_for(repository, repo_digests, approved=approved, preferred=preferred)
    if digest is None or store_kind() == "classic":
        return digest
    if known is not None and digest == known:
        return digest
    if probe is None:
        return None
    ref = f"{repository}@{digest}"
    try:
        served = probe(ref)
    except ProbeError as e:
        raise Unconfirmed(f"could not confirm {ref} with the registry: {e}",
                          failed=True) from e
    if served != digest:
        raise Unconfirmed(f"the registry serves {served} for {ref}, not that digest (a "
                          f"local index digest the containerd image store recorded)",
                          failed=False)
    return digest
