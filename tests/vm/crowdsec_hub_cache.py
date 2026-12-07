# SPDX-License-Identifier: Apache-2.0
"""The CrowdSec hub snapshot a rehearsal VM installs from, built from Debian.

The Debian crowdsec package ships a full copy of the hub (index, parsers,
scenarios, collections: /usr/share/crowdsec/hub). The harness's local mirror
serves that copy as "hub-cdn.crowdsec.net", so a rehearsal VM's
`cscli hub update` and `cscli collections install` never touch CrowdSec's
servers. This module builds the snapshot from the package: its only network
host is deb.debian.org.

Cache layout (CACHE/crowdsec-hub/):
    hub/            the hub tree: .index.json, collections/..., parsers/...
    manifest.json   {"source", "version", "branch", "patched": [...]}
fetch_crowdsec_hub_cache.py can replace it with the real hub's files.
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import shutil
import tarfile
import urllib.request
from pathlib import Path
from typing import Callable

DEBIAN = "https://deb.debian.org/debian"
PACKAGES_INDEX = f"{DEBIAN}/dists/trixie/main/binary-amd64/Packages.xz"
HUB_IN_DEB = "usr/share/crowdsec/hub/"
INDEX = ".index.json"


def _download(url: str) -> bytes:
    if "crowdsec.net" in url:
        raise RuntimeError(f"refusing to contact CrowdSec: {url}")
    with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 (fixed https URLs)
        return r.read()


def pick_package(packages_text: str, name: str = "crowdsec") -> dict[str, str]:
    """The `Package: name` stanza of a Debian Packages file, as a dict."""
    for stanza in packages_text.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in stanza.splitlines()
                      if ": " in line and not line.startswith(" "))
        if fields.get("Package") == name:
            return fields
    raise RuntimeError(f"package {name!r} not in the Debian Packages index")


def _ar_members(deb: bytes):
    """(name, data) of each member of an ar archive (a .deb)."""
    if deb[:8] != b"!<arch>\n":
        raise RuntimeError("not a .deb (no ar magic)")
    pos = 8
    while pos < len(deb):
        header = deb[pos:pos + 60]
        name, size = header[:16].decode().strip().rstrip("/"), int(header[48:58])
        pos += 60
        yield name, deb[pos:pos + size]
        pos += size + (size % 2)


def extract_hub(deb: bytes, hub_dir: Path) -> None:
    """Write the package's hub tree into hub_dir (replacing it)."""
    data = next((d for n, d in _ar_members(deb) if n.startswith("data.tar")), None)
    if data is None:
        raise RuntimeError("the .deb has no data.tar member")
    if data[:6] == b"\xfd7zXZ\x00":
        data = lzma.decompress(data)
    shutil.rmtree(hub_dir, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar:
            rel = m.name.lstrip("./")
            if not m.isfile() or not rel.startswith(HUB_IN_DEB):
                continue
            target = hub_dir / rel[len(HUB_IN_DEB):]
            if hub_dir.resolve() not in target.resolve().parents:
                raise RuntimeError(f"unsafe path in .deb: {m.name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(m).read())
    if not (hub_dir / INDEX).is_file():
        raise RuntimeError(f"the .deb's hub has no {INDEX}")


def reconcile_digests(hub_dir: Path) -> list[str]:
    """Make the index's digests describe the files shipped next to it.

    Debian patches some hub items (the sshd parser, for sshd-session), so the
    index's digest for them is the upstream file's and cscli would refuse the
    download ("Downloaded version doesn't match index"). Returns the item
    paths whose digest was rewritten.
    """
    index = json.loads((hub_dir / INDEX).read_text())
    patched = []
    for items in index.values():
        for item in items.values():
            f = hub_dir / item["path"]
            version = item["versions"][item["version"]]
            if f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() != version["digest"]:
                version["digest"] = hashlib.sha256(f.read_bytes()).hexdigest()
                patched.append(item["path"])
    (hub_dir / INDEX).write_text(json.dumps(index, indent=1))
    return patched


def build_from_debian(cache_root: Path, download: Callable[[str], bytes] = _download) -> dict:
    """Fill cache_root from the trixie crowdsec package; return the manifest."""
    pkg = pick_package(lzma.decompress(download(PACKAGES_INDEX)).decode())
    deb = download(f"{DEBIAN}/{pkg['Filename']}")
    if hashlib.sha256(deb).hexdigest() != pkg["SHA256"]:
        raise RuntimeError("crowdsec .deb does not match the SHA256 in Debian's index")
    shutil.rmtree(cache_root, ignore_errors=True)
    extract_hub(deb, cache_root / "hub")
    upstream = pkg["Version"].split("-")[0]
    manifest = {"source": f"debian {pkg['Version']}", "version": pkg["Version"],
                "branch": f"v{upstream}", "patched": reconcile_digests(cache_root / "hub")}
    (cache_root / "manifest.json").write_text(json.dumps(manifest, indent=1))
    return manifest


def load_manifest(cache_root: Path) -> dict | None:
    f = cache_root / "manifest.json"
    return json.loads(f.read_text()) if f.is_file() else None


def ensure(cache_root: Path) -> dict:
    """The cache's manifest, building the Debian-derived cache if it is absent."""
    manifest = load_manifest(cache_root)
    if manifest is None:
        print(f"  Building the CrowdSec hub cache from Debian's package: {cache_root}")
        manifest = build_from_debian(cache_root)
    return manifest
