#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CI's Docker Hub images, fetched once into a local registry mirror.

Docker Hub caps the pulls CI may make, and every Docker job used to pull the
same images. The `images` job fetches each image the Docker jobs use from
Docker Hub once, through a pull-through registry, and a shared Actions cache
(or a one-day artifact on a cache miss) carries that registry's storage to
every Docker job. There a plain registry
serves it as the daemons' Docker Hub mirror (scripts/ci-image-mirror.sh), so
a test's pull is a real registry pull: the same manifests, digests and
RepoDigests as from Docker Hub, which `docker load` could not give.

Subcommands:
  list                 the images, one per line
  key                  the cache key: the images, this file and
                       ci-image-mirror.sh, and the ISO week (floating tags
                       are fetched afresh once a week)
  populate URL RECORD  fetch every image through the pull-through registry at
                       URL, with the artifacts Docker Hub lists as referring
                       to it (signatures: Docker 29 fetches them); write each
                       image's top-level digest and the referrers to RECORD
  retain URL RECORD    offline: retain only current images and referrers that
                       verify; an absent record starts empty
  populate-missing URL RECORD
                       fetch only images absent from the retained record
  verify URL RECORD    fail unless the registry at URL serves every image and
                       referrer whole, under the digests RECORD holds
  canary LOG RECORD    pull two images and build FROM one through this host's
                       daemon; fail unless the mirror served each (a daemon
                       request in LOG) and the pulls keep RECORD's digests
                       (RepoDigests); remove what it made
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
HUB = "https://registry-1.docker.io"
# A Combined Log Format line of the registry: the request and status, and
# (parsed on its own, so a change there cannot hide an error) the user agent.
REQUEST = re.compile(r'"([A-Z]+) (/v2/\S*) HTTP/[\d.]+" (\d{3})\b')
AGENT = re.compile(r'"([^"]*)"\s*$')
OURS = "Python-urllib/"  # populate and verify; every other agent is a daemon's
# The registry has no referrers API: a daemon's listing falls through to
# Docker Hub's (a listing, not a pull). What it lists is in the mirror.
_COMPONENT = r"(?!(?:manifests|blobs|tags|referrers)/)[a-z0-9]+(?:[._-][a-z0-9]+)*"
REFERRERS = re.compile(rf"^/v2/{_COMPONENT}(?:/{_COMPONENT})*/referrers/sha256:[0-9a-f]{{64}}"
                       r"(\?\S*)?$")
# When Docker Hub does not answer that listing, containerd asks for the tag it
# falls back to, sha256-<the digest's hex>, which is the same lookup and no pull.
FALLBACK = re.compile(rf"^(/v2/{_COMPONENT}(?:/{_COMPONENT})*/manifests/sha256)-([0-9a-f]{{64}})(\?\S*)?$")
# What only a pull asks for: a daemon request proves a daemon used the mirror
# only on these paths (not on a /v2/ readiness probe).
PULL = re.compile(rf"^/v2/{_COMPONENT}(?:/{_COMPONENT})*/(?:manifests|blobs)/")
# Images tests ask Docker Hub for on purpose, knowing none exists: the
# mirror's 404 for the manifest is the answer they test (the daemon may then
# ask Docker Hub too, and get no image either). Exact names, manifests only,
# 404 only, each with the test that uses it (tests/test_ci_images.py checks).
DELIBERATE = {
    # A built service's local image name: a plain `compose pull` fails on it.
    re.compile(r"^/v2/library/myapp-[0-9a-f]{8}-web-local/manifests/latest(\?\S*)?$"):
        "tests/integration/test_container_update_pull.py",
}
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_REFERRERS = 50  # per repository; far more means something is wrong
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


def _digest(value: str, where: str) -> str:
    """A digest from a manifest or listing, used in a URL and the record: only
    sha256, which _manifest and _blob check the content against."""
    if not isinstance(value, str) or not DIGEST.match(value):
        raise RuntimeError(f"{where}: {value!r} is not a sha256 digest")
    return value


def _children(doc: dict) -> list[str]:
    """The platform's manifests in an index, and their attestation manifests."""
    entries = doc.get("manifests", [])
    mine = [_digest(m["digest"], "an index entry") for m in entries
            if (m.get("platform", {}).get("os"), m.get("platform", {}).get("architecture"))
            == PLATFORM]
    if not mine:
        raise RuntimeError(f"the index names no {'/'.join(PLATFORM)} image")
    attest = [_digest(m["digest"], "an index entry") for m in entries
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


def _blobs(base: str, repo: str, manifests: list[dict], fetch: bool) -> int:
    blobs = {_digest(m["config"]["digest"], f"{repo} config") for m in manifests}
    blobs |= {_digest(layer["digest"], f"{repo} layer")
              for m in manifests for layer in m.get("layers", [])}
    for digest in sorted(blobs):
        _blob(base, repo, digest, fetch)
    return len(blobs)


def walk(base: str, ref: str, fetch: bool) -> tuple[str, list[str], int]:
    """Request ref's manifests and blobs from base (blobs in full when fetch,
    else HEAD); returns its top-level digest, every manifest digest walked,
    and the number of blobs."""
    repo, reference = split(ref)
    media, doc, top = _manifest(base, repo, reference)
    digests, manifests = [top], [doc]
    if media in INDEXES:
        digests += _children(doc)
        manifests = [_manifest(base, repo, d)[1] for d in digests[1:]]
    return top, digests, _blobs(base, repo, manifests, fetch)


def walk_artifact(base: str, repo: str, digest: str, fetch: bool) -> int:
    """A referrer (a signature, say): one manifest and its blobs."""
    media, doc, _ = _manifest(base, repo, digest)
    if media in INDEXES:
        raise RuntimeError(f"{repo}@{digest}: a referrer that is an index is not supported")
    return _blobs(base, repo, [doc], fetch)


def _hub_token(repo: str) -> str:
    """Anonymous: Docker Hub's referrers listing is not a pull."""
    url = ("https://auth.docker.io/token?service=registry.docker.io"
           f"&scope=repository:{repo}:pull")
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.load(resp)["token"]


def hub_referrers(repo: str, digest: str, token: str) -> list[str]:
    """The manifests Docker Hub lists as referring to repo@digest."""
    req = urllib.request.Request(f"{HUB}/v2/{repo}/referrers/{digest}", headers={
        "Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES[0]})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.headers.get("Link"):
            raise RuntimeError(f"{repo}@{digest}: Docker Hub pages its referrers list")
        return [_digest(m["digest"], f"Docker Hub's referrers of {repo}@{digest}")
                for m in json.load(resp).get("manifests", [])]


def referrers(repo: str, digests: list[str]) -> list[str]:
    """Every manifest referring to one of digests, or to such a referrer."""
    token, found, todo = _hub_token(repo), [], list(digests)
    while todo:
        for d in hub_referrers(repo, todo.pop(), token):
            if d not in found and d not in digests:
                found.append(d)
                todo.append(d)
        if len(found) > MAX_REFERRERS:
            raise RuntimeError(f"{repo}: more than {MAX_REFERRERS} referrers on Docker Hub")
    return sorted(found)


def _populate(base: str, ref: str, record: dict) -> str:
    top, digests, blobs = walk(base, ref, fetch=True)
    repo = split(ref)[0]
    extra = [d for d in referrers(repo, digests) if d not in record["referrers"].get(repo, [])]
    blobs += sum(walk_artifact(base, repo, d, fetch=True) for d in extra)
    if extra:
        record["referrers"][repo] = sorted({*record["referrers"].get(repo, []), *extra})
    record["images"][ref] = top
    return f"{top}, {blobs} blobs, {len(extra)} referrers"


def _verify(base: str, ref: str, record: dict) -> str:
    top, _, blobs = walk(base, ref, fetch=False)
    if top != record["images"][ref]:
        raise RuntimeError(f"served as {top}, recorded as {record['images'][ref]}")
    return f"{top}, {blobs} blobs"


def load_record(path: Path) -> dict:
    """digests.json, checked: every digest in it ends up in a URL."""
    record = json.loads(path.read_text())
    images_, referrers_ = record.get("images"), record.get("referrers")
    if not (isinstance(images_, dict) and isinstance(referrers_, dict)):
        raise RuntimeError(f"{path}: not a record of images and referrers")
    for ref, digest in images_.items():
        _digest(digest, f"{path}: {ref}")
    for repo, digests in referrers_.items():
        if not isinstance(digests, list):
            raise RuntimeError(f"{path}: the referrers of {repo} are not a list")
        for digest in digests:
            _digest(digest, f"{path}: a referrer of {repo}")
    return record


# A manifest of the wrong shape (a field of another type) is an error line too.
FAILURES = (urllib.error.URLError, RuntimeError, KeyError, ValueError, TypeError,
            AttributeError)


def retain(base: str, path: Path) -> int:
    """Check restored storage offline before enabling any upstream requests.

    A missing image or referrer makes its repository eligible for repair;
    removed images are omitted from the new record. Invalid records fail closed.
    """
    try:
        record = load_record(path) if path.exists() else {"images": {}, "referrers": {}}
        kept = {"images": {}, "referrers": {}}
        for ref in images():
            if ref not in record["images"]:
                continue
            repo = split(ref)[0]
            try:
                _verify(base, ref, record)
                for digest in record["referrers"].get(repo, []):
                    walk_artifact(base, repo, digest, fetch=False)
            except FAILURES as e:
                print(f"Repair {ref}: {e}", flush=True)
                continue
            kept["images"][ref] = record["images"][ref]
            if repo in record["referrers"]:
                kept["referrers"][repo] = record["referrers"][repo]
        path.write_text(json.dumps(kept, indent=1, sort_keys=True) + "\n")
    except (OSError, ValueError, RuntimeError) as e:
        print(f"::error::CI image record: {e}")
        return 1
    return 0


def _each(base: str, path: Path, fetch: bool, missing_only: bool = False) -> int:
    """populate (fetch, then write the record) or verify (against it)."""
    refs = images()
    try:
        record = ({"images": {}, "referrers": {}}
                  if fetch and not missing_only else load_record(path))
    except (OSError, ValueError, RuntimeError) as e:
        print(f"::error::CI image record: {e}")
        return 1
    if not fetch and sorted(record["images"]) != refs:
        print(f"::error::{path} records {sorted(record['images'])}, not the image list {refs}")
        return 1
    bad = []
    for ref in refs:
        if missing_only and ref in record["images"]:
            print(f"{ref}: already verified locally", flush=True)
            continue
        try:
            print(f"{ref}: {(_populate if fetch else _verify)(base, ref, record)}", flush=True)
        except FAILURES as e:
            bad.append(ref)
            print(f"::error::CI image {ref}: {e}", flush=True)
    if not fetch:
        for repo, digests in sorted(record["referrers"].items()):
            for d in digests:
                try:
                    walk_artifact(base, repo, d, fetch=False)
                except FAILURES as e:
                    bad.append(f"{repo}@{d}")
                    print(f"::error::CI image referrer {repo}@{d}: {e}", flush=True)
    if bad:
        print(f"{len(bad)} image(s) not served whole by {base}: {', '.join(bad)}",
              file=sys.stderr)
        return 1
    if fetch:
        path.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    return 0


def _requests(text: str) -> list[tuple[str, int, str]]:
    """(path, status, user agent or "") of each /v2/ request logged."""
    found = []
    for line in text.splitlines():
        if request := REQUEST.search(line):
            agent = AGENT.search(line)
            found.append((request[2], int(request[3]), agent[1] if agent else ""))
    return found


def _daemon(path: str, agent: str) -> bool:
    """A daemon's pull request: a manifest or blob, from an agent not ours
    ("-" is Combined Log Format's none)."""
    return bool(PULL.match(path)) and agent not in ("", "-") and not agent.startswith(OURS)


def _listings(requests: list[tuple[str, int, str]]) -> list[tuple[str, int, str]]:
    """The referrers lookups the mirror answered with 404: listings, and the
    fallback tag of a digest whose manifest the log shows the mirror serving
    from the same repository."""
    served = {path.partition("?")[0] for path, status, _ in requests if status < 300}
    return [r for r in requests if r[1] == 404 and (
        REFERRERS.match(r[0])
        or (tag := FALLBACK.match(r[0])) and f"{tag[1]}:{tag[2]}" in served)]


def misses(log: Path) -> int:
    requests = _requests(log.read_text(errors="replace"))
    listings = _listings(requests)
    daemon = [r for r in requests if _daemon(r[0], r[2]) and r not in listings]
    if not daemon:
        print(f"{log} records no request from a daemon (in the expected format): no pull "
              "reached the mirror, so the miss check cannot vouch for any", file=sys.stderr)
        return 1
    deliberate = [r for r in requests if r[1] == 404 and any(p.match(r[0]) for p in DELIBERATE)]
    # Any error answer, not only 404: moby and containerd then try the next
    # endpoint, Docker Hub, and say nothing.
    missed = sorted({(path, status) for path, status, _ in requests if status >= 400}
                    - {(path, status) for path, status, _ in listings + deliberate})
    for path, status in missed:
        print(f"::error::The CI image mirror answered {status} for {path}, so the daemon "
              "pulled it from Docker Hub. An image: name it in tests/integration/images.py "
              "(or a file scripts/ci-images.py scans). A referrer (signature, SBOM) Docker Hub "
              "added since the images job ran: refresh the mirror (change scripts/ci-images.py "
              "or wait for next week's key).")
    print(f"{len(requests)} mirror requests ({len(daemon)} from daemons), {len(missed)} failed; "
          f"{len(listings)} referrers listings went to Docker Hub (no pulls); "
          f"{len(deliberate)} deliberate misses (tests asking for images that exist nowhere)")
    return 1 if missed else 0


def _docker(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True,
                          check=True, timeout=600).stdout.strip()


def _served(log: Path, start: int, repo: str) -> bool:
    """Whether a daemon fetched one of repo's manifests from the mirror since start."""
    with log.open(errors="replace") as f:
        f.seek(start)
        return any(_daemon(path, agent) and path.startswith(f"/v2/{repo}/manifests/")
                   and status < 300
                   for path, status, agent in _requests(f.read()))


def canary(log: Path, record: Path) -> int:
    """The daemon pulls, and its builder resolves FROM, through the mirror;
    pulls keep Docker Hub's digests."""
    recorded = load_record(record)["images"]
    bad, ids = [], set()
    # First, and by tag: --pull must then resolve it at a registry (a pinned
    # digest already in the store may be answered locally).
    start = log.stat().st_size
    built = _docker("build", "--pull", "-q", "-",
                    stdin=f"FROM {CANARIES[1]}\nLABEL ci-image-mirror=canary\n")
    ids.add(built.splitlines()[-1])
    if not _served(log, start, split(CANARIES[1])[0]):
        bad.append(f"docker build --pull FROM {CANARIES[1]}: the builder resolved it "
                   "without asking the mirror")
    for ref in CANARIES:
        start = log.stat().st_size
        _docker("pull", "-q", ref)
        image_id, listed = _docker("image", "inspect", "--format",
                                   "{{.Id}} {{json .RepoDigests}}", ref).split(" ", 1)
        ids.add(image_id)
        digests = json.loads(listed) or []
        if not _served(log, start, split(ref)[0]):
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
        case ["retain", url, record]:
            return retain(url.rstrip("/"), Path(record))
        case ["populate-missing", url, record]:
            return _each(url.rstrip("/"), Path(record), fetch=True, missing_only=True)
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
