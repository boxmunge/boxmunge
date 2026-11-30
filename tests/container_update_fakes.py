# SPDX-License-Identifier: Apache-2.0
"""A registry and a Docker daemon for container-update's unit tests.

The registry maps each tag to the digest it names now; `probe` answers
`docker buildx imagetools inspect` from it. The local image store holds
images by `repository@digest` (and the deploy's tags); `docker pull
<repository>@<digest>` adds one. `up` creates each service's container from
the image the rendered file names: the overlay (compose.boxmunge.yml) for a
project, compose.override.yml for Caddy, else compose.yml's tag. Every
docker argv the code runs is recorded.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import yaml

from boxmunge.docker_containers import LocalImage
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref

T0 = datetime(2026, 12, 1, 3, 10, tzinfo=timezone.utc)
DAY = timedelta(days=1)


def manifest(n: int) -> bytes:
    """The raw manifest the registry serves for image n."""
    return json.dumps({"schemaVersion": 2,
                       "mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "annotations": {"n": str(n)}}).encode()


def digest(n: int) -> str:
    """Image n's digest: the sha256 of its manifest, as the probe computes it."""
    return "sha256:" + hashlib.sha256(manifest(n)).hexdigest()


def image_id(n: int) -> str:
    return "sha256:" + f"{n + 10:x}" * 64


class DigestDocker:
    def __init__(self, monkeypatch, fake_containers, paths, project: str,
                 services: dict[str, str]):
        import boxmunge.container_update as cu
        self.paths, self.project, self.services = paths, project, services
        self.containers = fake_containers
        self._manifests = {digest(n): manifest(n) for n in range(1, 10)}
        self.registry = {ref: digest(1) for ref in services.values()}
        self.store: dict[str, str] = {}
        for ref in services.values():
            self.store[self._by_digest(ref, digest(1))] = image_id(1)
            self.store[ref] = image_id(1)
        self.health: dict[str, str] = {image_id(n): "healthy" for n in range(1, 6)}
        self.argv: list[list[str]] = []
        self.ups = 0
        self.probe_error: str | None = None
        self.now = T0
        monkeypatch.setattr("boxmunge.docker_run.run", self._run)
        monkeypatch.setattr("boxmunge.compose_guard.compose_up", self._up)
        monkeypatch.setattr("boxmunge.docker_containers.local_image", self._local_image)
        monkeypatch.setattr("boxmunge.supply_chain.drift.local_image", self._local_image)
        monkeypatch.setattr("boxmunge.container_recreate.HEALTHCHECK_POLL_INTERVAL_SEC", 0)
        monkeypatch.setattr(cu, "_now", lambda: self.now)
        # The unit tier's `compose config` resolves compose.yml alone (conftest),
        # so the start would see the tag, not the overlay's digest: the digest
        # identity check runs for real in tests/integration.
        monkeypatch.setattr("boxmunge.compose_guard.digest_identity_problem",
                            lambda *a, **k: None)
        self._create()

    @staticmethod
    def _by_digest(ref: str, d: str) -> str:
        return parse_image_ref(ref).by_digest(d)

    def seed_ledger(self) -> None:
        """Every service approved at digest 1 by its deploy, ten days ago."""
        entries = {
            svc: Entry(ref=ref, repository=parse_image_ref(ref).repository,
                       approved=Approval(digest(1), "deploy", T0 - 10 * DAY),
                       image_id=image_id(1), seen=(Seen(digest(1), T0 - 10 * DAY),),
                       last_failed=None, verified=None)
            for svc, ref in self.services.items()}
        update_ledger(self.paths, self.project,
                      lambda _: Ledger(self.project, entries, {}))

    def publish(self, ref: str, n: int) -> None:
        """The publisher pushes image n as `ref`."""
        self.registry[ref] = digest(n)
        self._published = getattr(self, "_published", {})
        self._published[self._by_digest(ref, digest(n))] = image_id(n)

    def pulls(self) -> list[str]:
        return [a[2] for a in self.argv if a[:2] == ["docker", "pull"]]

    def running(self) -> dict[str, str]:
        return {c.service: c.image_id for c in self.containers(self.project)}

    def _run(self, cmd, **kwargs):
        self.argv.append(list(cmd))
        if cmd[:4] == ["docker", "buildx", "imagetools", "inspect"]:
            assert kwargs.get("text") is False, "the probe hashes the raw bytes"
            if self.probe_error is not None:
                return SimpleNamespace(returncode=1, stdout=b"",
                                       stderr=self.probe_error.encode())
            return SimpleNamespace(returncode=0, stdout=self._manifests[self.registry[cmd[-1]]],
                                   stderr=b"")
        if cmd[:2] == ["docker", "pull"]:
            ref = cmd[2]
            published = getattr(self, "_published", {})
            if ref not in published and ref not in self.store:
                return SimpleNamespace(returncode=1, stdout="", stderr=f"not found: {ref}")
            self.store[ref] = published.get(ref, self.store.get(ref))
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected docker command {cmd}")

    def _local_image(self, ref):
        found = self.store.get(ref)
        return None if found is None else LocalImage(image_id=found, repo_digests=())

    def _rendered(self) -> dict[str, str]:
        files = (["compose.override.yml"] if self.project == "caddy"
                 else ["compose.boxmunge.yml"])
        base = self.paths.caddy if self.project == "caddy" else \
            self.paths.project_dir(self.project)
        images = dict(self.services)
        for name in files:
            path = base / name
            if path.exists():
                doc = yaml.safe_load(path.read_text()) or {}
                for svc, spec in (doc.get("services") or {}).items():
                    if svc in images and isinstance(spec, dict) and "image" in spec:
                        images[svc] = spec["image"]
        return images

    def _create(self) -> None:
        self.containers.remove(self.project)
        for svc, ref in self._rendered().items():
            image = self.store[ref]
            self.containers.run(self.project, svc, image, health=self.health[image])

    def _up(self, *args, **kwargs):
        self.ups += 1
        self._create()
