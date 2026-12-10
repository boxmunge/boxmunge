#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CI's Docker Hub images, fetched once into a local registry mirror.

Docker Hub caps the pulls CI may make, and every Docker job used to pull the
same images. The `images` job fetches each image the Docker jobs use from
Docker Hub once, through a pull-through registry, and the Actions cache
carries that registry's storage to every Docker job. There a plain registry
serves it as the daemons' Docker Hub mirror (scripts/ci-image-mirror.sh), so
a test's pull is a real registry pull: the same manifests, digests and
RepoDigests as from Docker Hub, which `docker load` could not give.

Subcommands:
  list                 the images, one per line
  key                  the cache key: the images, this file and
                       ci-image-mirror.sh, and the ISO week (floating tags
                       are fetched afresh once a week)
  populate URL RECORD  fetch every image through the pull-through registry at
                       URL; write each one's top-level digest to RECORD (JSON)
  verify URL RECORD    fail unless the registry at URL serves every image
                       whole, under the digest RECORD holds
  canary LOG RECORD    pull two images through this host's daemon and fail
                       unless the mirror served them (a daemon request in
                       LOG) under RECORD's digests (RepoDigests); remove them
  misses LOG           fail if the access log shows a request the mirror
                       answered with an error (the daemon then fell back to
                       Docker Hub, silently), or no daemon request at all
"""
from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# Beside tests/integration/images.py's IMAGES and USERNS_IMAGES: the
# repository's own images the tests build or start, by their FROM and image:
# lines.
BUILT = ("system/Dockerfile", "buildkit/Dockerfile", "canary/Dockerfile",
         "canary/compose.yml", "caddy/compose.yml", "caddy/floor/compose.yml")
BASE = re.compile(r"""^(?:FROM|\s*image:)\s+["']?([^"'\s]+)""", re.M)
# The userns-dind job's own daemons, from its matrix.
DIND = re.compile(r"\bdocker:[\w.-]+-dind@sha256:[0-9a-f]{64}\b")
PLATFORM = ("linux", "amd64")  # every Docker job but arm64 (which pulls its one image)
MANIFEST_TYPES = ("application/vnd.oci.image.index.v1+json",
                  "application/vnd.docker.distribution.manifest.list.v2+json",
                  "application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")
INDEXES = MANIFEST_TYPES[:2]
# A Combined Log Format line of the registry: path, status, user agent.
ACCESS = re.compile(r'"(?:GET|HEAD) (/v2/\S+/(?:manifests|blobs)/\S+) HTTP/[\d.]+" (\d{3}) '
                    r'\S+ "[^"]*" "([^"]*)"')
OURS = "Python-urllib/"  # populate and verify; every other agent is a daemon's
# A digest-pinned and a tag image, both small, both in the list.
CANARIES = ("busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
            "busybox:1.36")


def _images_module():
    path = REPO / "tests" / "integration" / "images.py"
    spec = importlib.util.spec_from_file_location("ci_images_list", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path} as a module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _on_docker_hub(ref: str) -> bool:
    first, _, rest = ref.partition("/")
    return not rest or first == "docker.io" or not ("." in first or ":" in first
                                                    or first == "localhost")


def images() -> list[str]:
    mod = _images_module()
    found = set(mod.IMAGES | mod.USERNS_IMAGES)
    for name in BUILT:
        found |= set(BASE.findall((REPO / name).read_text()))
    found |= set(DIND.findall((REPO / ".github" / "workflows" / "ci.yml").read_text()))
    return sorted(ref for ref in found if _on_docker_hub(ref))


def key() -> str:
    digest = hashlib.sha256("\n".join(images()).encode())
    digest.update(Path(__file__).read_bytes())
    digest.update((Path(__file__).parent / "ci-image-mirror.sh").read_bytes())
    year, week, _ = datetime.date.today().isocalendar()
    return f"ci-images-{digest.hexdigest()[:16]}-{year}w{week:02d}"


def split(ref: str) -> tuple[str, str]:
    """(repository path on Docker Hub, tag or digest) of an image reference."""
    name, _, digest = ref.partition("@")
    name = name.removeprefix("docker.io/")
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    else:
        tag = "latest"
    if "/" not in name:
        name = f"library/{name}"
    return name, digest or tag


def _request(url: str, method: str = "GET", accept: str | None = None):
    req = urllib.request.Request(url, method=method)
    if accept:
        req.add_header("Accept", accept)
    return urllib.request.urlopen(req, timeout=600)


def _manifest(base: str, repo: str, reference: str) -> tuple[str, dict, str]:
    """(media type, parsed manifest, its digest) of repo:reference."""
    with _request(f"{base}/v2/{repo}/manifests/{reference}",
                  accept=", ".join(MANIFEST_TYPES)) as resp:
        body = resp.read()
        media = resp.headers.get_content_type()
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if reference.startswith("sha256:") and digest != reference:
        raise RuntimeError(f"{repo}@{reference}: the registry served {digest}")
    doc = json.loads(body)
    media = doc.get("mediaType") or media
    if media not in MANIFEST_TYPES:
        raise RuntimeError(f"{repo}:{reference}: unexpected manifest type {media}")
    return media, doc, digest


def _children(doc: dict) -> list[str]:
    """The platform's manifests in an index, and their attestation manifests."""
    entries = doc.get("manifests", [])
    mine = [m["digest"] for m in entries
            if (m.get("platform", {}).get("os"), m.get("platform", {}).get("architecture"))
            == PLATFORM]
    if not mine:
        raise RuntimeError(f"the index names no {'/'.join(PLATFORM)} image")
    attest = [m["digest"] for m in entries
              if m.get("annotations", {}).get("vnd.docker.reference.digest") in mine]
    return mine + attest


def _blob(base: str, repo: str, digest: str, fetch: bool) -> None:
    url = f"{base}/v2/{repo}/blobs/{digest}"
    if not fetch:
        _request(url, method="HEAD").close()
        return
    sha = hashlib.sha256()
    with _request(url) as resp:
        while chunk := resp.read(1 << 20):
            sha.update(chunk)
    if "sha256:" + sha.hexdigest() != digest:
        raise RuntimeError(f"{repo} blob {digest}: the content does not match its digest")


def walk(base: str, ref: str, fetch: bool) -> tuple[str, int]:
    """Request ref's manifests and blobs from base (blobs in full when fetch,
    else HEAD); returns its top-level digest and the number of blobs."""
    repo, reference = split(ref)
    media, doc, top = _manifest(base, repo, reference)
    manifests = [doc]
    if media in INDEXES:
        manifests = [_manifest(base, repo, d)[1] for d in _children(doc)]
    blobs = {m["config"]["digest"] for m in manifests}
    blobs |= {layer["digest"] for m in manifests for layer in m.get("layers", [])}
    for digest in sorted(blobs):
        _blob(base, repo, digest, fetch)
    return top, len(blobs)


def _each(base: str, record: Path, fetch: bool) -> int:
    """populate (fetch, then write record) or verify (against record)."""
    refs = images()
    recorded = {} if fetch else json.loads(record.read_text())
    if not fetch and sorted(recorded) != refs:
        print(f"::error::{record} records {sorted(recorded)}, not the image list {refs}")
        return 1
    seen, bad = {}, []
    for ref in refs:
        try:
            seen[ref], blobs = walk(base, ref, fetch)
            if not fetch and seen[ref] != recorded[ref]:
                raise RuntimeError(f"served as {seen[ref]}, recorded as {recorded[ref]}")
            print(f"{ref}: {seen[ref]}, {blobs} blobs", flush=True)
        except (urllib.error.URLError, RuntimeError, KeyError, ValueError) as e:
            bad.append(ref)
            print(f"::error::CI image {ref}: {e}", flush=True)
    if bad:
        print(f"{len(bad)} image(s) not served whole by {base}: {', '.join(bad)}",
              file=sys.stderr)
        return 1
    if fetch:
        record.write_text(json.dumps(seen, indent=1, sort_keys=True) + "\n")
    return 0


def _requests(text: str) -> list[tuple[str, int, str]]:
    """(path, status, user agent) of each manifest or blob request logged."""
    return [(path, int(status), agent) for path, status, agent in ACCESS.findall(text)]


def misses(log: Path) -> int:
    requests = _requests(log.read_text(errors="replace"))
    daemon = [r for r in requests if not r[2].startswith(OURS)]
    if not daemon:
        print(f"{log} records no request from a daemon (in the expected format): no pull "
              "reached the mirror, so the miss check cannot vouch for any", file=sys.stderr)
        return 1
    # Any error answer, not only 404: moby and containerd then try the next
    # endpoint, Docker Hub, and say nothing.
    missed = sorted({(path, status) for path, status, _ in requests if status >= 400})
    for path, status in missed:
        print(f"::error::The CI image mirror answered {status} for {path}, so the daemon "
              "pulled it from Docker Hub. Name the image in tests/integration/images.py "
              "(or a file scripts/ci-images.py scans).")
    print(f"{len(requests)} mirror requests ({len(daemon)} from daemons), {len(missed)} failed")
    return 1 if missed else 0


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True,
                          timeout=600).stdout.strip()


def canary(log: Path, record: Path) -> int:
    """The daemon pulls through the mirror, and keeps Docker Hub's digests."""
    recorded = json.loads(record.read_text())
    bad, ids = [], set()
    for ref in CANARIES:
        start = log.stat().st_size
        _docker("pull", "-q", ref)
        with log.open(errors="replace") as f:
            f.seek(start)
            served = [r for r in _requests(f.read()) if not r[2].startswith(OURS)
                      and r[0].startswith(f"/v2/{split(ref)[0]}/manifests/") and r[1] < 300]
        image_id, listed = _docker("image", "inspect", "--format",
                                   "{{.Id}} {{json .RepoDigests}}", ref).split(" ", 1)
        ids.add(image_id)
        digests = json.loads(listed) or []
        if not served:
            bad.append(f"{ref}: the daemon pulled it without asking the mirror")
        if recorded[ref] not in {d.rpartition("@")[2] for d in digests}:
            bad.append(f"{ref}: RepoDigests {digests} lack the recorded {recorded[ref]}")
    _docker("image", "rm", "-f", *sorted(ids))  # leave the store as the tests expect it
    for line in bad:
        print(f"::error::CI image mirror canary: {line}")
    print("canary: " + ("FAILED" if bad else "the daemon pulls through the mirror"))
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    match argv:
        case ["list"]:
            print("\n".join(images()))
        case ["key"]:
            print(key())
        case ["populate", url, record]:
            return _each(url.rstrip("/"), Path(record), fetch=True)
        case ["verify", url, record]:
            return _each(url.rstrip("/"), Path(record), fetch=False)
        case ["canary", log, record]:
            return canary(Path(log), Path(record))
        case ["misses", log]:
            return misses(Path(log))
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
