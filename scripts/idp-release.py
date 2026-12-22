#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The release's identity service (IdP) image steps that need more than shell.

Stdlib only: the publish job runs no third-party Python. The pin format and
the image's names come from src/boxmunge/identity/image_pin.py.

  gate --tag vX.Y.Z[-rc.N]   print true when the release publishes the IdP
                             image (0.14.0 and later), else false
  tree --tag TAG             the tagged tree's checks: no local_build pin, and
                             from 0.14.0 a valid image_source.json
  source                     print the pinned repo, tag and commit (tab-separated)
  version --cargo FILE       niobiumm's workspace version
  labels --inspect FILE --cargo FILE
                             the pushed index's per-platform labels
  index --raw FILE --ref REF the pushed index serves linux/amd64 and linux/arm64
  pin --bundle B --installer I --digest D
                             write image_pin.json into the bundle and the
                             installer's embedded copy of it, then check both
  check --bundle B --installer I (--digest D | --none)
                             what ships: the pin names D (or there is none)
  provenance --builder ID --invocation URL
                             print the SLSA v1 provenance predicate publish
                             attests to the image digest (cosign attest): the
                             index itself carries no attestation, so its digest
                             is reproducible
"""
from __future__ import annotations

import argparse
import base64
import gzip
import io
import json
import re
import sys
import tarfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from boxmunge.identity import image_pin  # noqa: E402  (stdlib only)

FIRST_RELEASE = (0, 14, 0)
PLATFORMS = {"linux/amd64", "linux/arm64"}
_TAG = re.compile(r"v([0-9]+)\.([0-9]+)\.([0-9]+)(?:-rc\.[1-9][0-9]*)?")
_SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
_MARK = b"\n__PAYLOAD__\n"
BUILDKIT_PIN = REPO / "buildkit-release" / "Dockerfile"
_BUILDKIT = re.compile(r"^FROM (moby/buildkit:v[0-9.]+@sha256:[0-9a-f]{64})$", re.M)


class Refused(Exception):
    pass


def publishes_idp(tag: str) -> bool:
    match = _TAG.fullmatch(tag)
    if not match:
        raise Refused(f"{tag!r} is not a release tag (vX.Y.Z or vX.Y.Z-rc.N)")
    return tuple(map(int, match.groups())) >= FIRST_RELEASE


def tree(tag: str) -> None:
    if image_pin.PIN_FILE.exists():
        text = image_pin.PIN_FILE.read_text(encoding="utf-8")
        if "local_build" in text:
            raise Refused(f"{image_pin.PIN_FILE.relative_to(REPO)} names a local build (local_build) "
                          "in a tagged tree. Remove it from the repository: the release writes the pin.")
    if publishes_idp(tag):
        image_pin.load_source()


def cargo_version(path: Path) -> str:
    try:
        version = tomllib.loads(path.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as exc:
        raise Refused(f"cannot read [workspace.package] version from {path}: {exc}") from None
    if not isinstance(version, str) or not _SEMVER.fullmatch(version):
        raise Refused(f"{path} names version {version!r}, not a semver version")
    return version


def labels(inspect: Path, cargo: Path) -> None:
    """`docker buildx imagetools inspect --format '{{json .Image}}'` of an
    index: a map of platform to image config."""
    doc = json.loads(inspect.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or "config" in doc:
        raise Refused("the pushed image is a single image, not an index for linux/amd64 and linux/arm64")
    platforms = set(doc) - {"unknown/unknown"}
    if platforms != PLATFORMS:
        raise Refused(f"the pushed index serves {sorted(platforms)}, not {sorted(PLATFORMS)}")
    want = {"niobiumm.contract": image_pin.IDP_CONTRACT_LABEL,
            "tungstenn.build": image_pin.IDP_BUILD_LABEL,
            "org.opencontainers.image.version": cargo_version(cargo),
            "org.opencontainers.image.revision": image_pin.load_source().commit}
    for platform in sorted(platforms):
        have = ((doc[platform] or {}).get("config") or {}).get("Labels") or {}
        wrong = {k: have.get(k) for k, v in want.items() if have.get(k) != v}
        if wrong:
            raise Refused(f"the {platform} image's labels {wrong} are not {({k: want[k] for k in wrong})}; "
                          "nothing was signed")


def index(raw: Path, ref: str) -> None:
    doc = json.loads(raw.read_text(encoding="utf-8"))
    kinds = ("application/vnd.oci.image.index.v1+json",
             "application/vnd.docker.distribution.manifest.list.v2+json")
    if doc.get("mediaType") not in kinds:
        raise Refused(f"{ref} is a single image ({doc.get('mediaType')}), not an index for "
                      "linux/amd64 and linux/arm64")
    found = {"%s/%s" % (e.get("platform", {}).get("os"), e.get("platform", {}).get("architecture"))
             for e in doc.get("manifests", [])
             if e.get("annotations", {}).get("vnd.docker.reference.type") != "attestation-manifest"}
    missing = sorted(PLATFORMS - found)
    if missing:
        raise Refused(f"{ref} has no {' or '.join(missing)} image (it has: {', '.join(sorted(found)) or 'none'})")
    print(f"{ref} serves {', '.join(sorted(found))}.")


def provenance(builder: str, invocation: str) -> dict:
    """What publish attests about the pushed index; build-idp-image.sh's parameters."""
    source = image_pin.load_source()
    found = _BUILDKIT.findall(BUILDKIT_PIN.read_text(encoding="utf-8"))
    if len(found) != 1:
        raise Refused(f"{BUILDKIT_PIN.relative_to(REPO)} pins no single moby/buildkit image by digest")
    return {
        "buildDefinition": {
            "buildType": "https://github.com/boxmunge/boxmunge/blob/main/scripts/build-idp-image.sh",
            "externalParameters": {
                "source": {"repository": f"https://github.com/{source.repo}", "tag": source.tag,
                           "commit": source.commit},
                "platforms": sorted(PLATFORMS)},
            "internalParameters": {
                "buildkit": found[0], "SOURCE_DATE_EPOCH": "committer time of the source commit",
                "output": "oci-mediatypes=true,rewrite-timestamp=true", "provenance": False, "sbom": False},
            "resolvedDependencies": [{"uri": f"git+https://github.com/{source.repo}@refs/tags/{source.tag}",
                                      "digest": {"gitCommit": source.commit}}]},
        "runDetails": {"builder": {"id": builder}, "metadata": {"invocationId": invocation}},
    }


def _read_bundle(data: bytes) -> list[tuple[tarfile.TarInfo, bytes | None]]:
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as tar:
        return [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()]


def _write_bundle(members: list[tuple[tarfile.TarInfo, bytes | None]]) -> bytes:
    """As scripts/build-bundle.py writes one: sorted, PAX, gzip mtime 0."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for info, data in sorted(members, key=lambda m: m[0].name):
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(buf.getvalue())
    return out.getvalue()


def _split_installer(data: bytes) -> tuple[bytes, bytes]:
    if data.count(_MARK) != 1:
        raise Refused("the installer does not hold exactly one __PAYLOAD__ marker")
    head, payload = data.split(_MARK)
    return head + _MARK, base64.b64decode(payload, validate=False)


def _pin_member(members) -> bytes | None:
    found = [data for info, data in members if info.name == image_pin.PIN_ARCNAME]
    if len(found) > 1 or (found and found[0] is None):
        raise Refused(f"the bundle holds {image_pin.PIN_ARCNAME} more than once or not as a file")
    return found[0] if found else None


def pin(bundle: Path, installer: Path, digest: str) -> None:
    data = bundle.read_bytes()
    head, embedded = _split_installer(installer.read_bytes())
    if embedded != data:
        raise Refused(f"{installer} does not embed {bundle}; rebuild both with `make installer`")
    members = [m for m in _read_bundle(data) if m[0].name != image_pin.PIN_ARCNAME]
    parent = image_pin.PIN_ARCNAME.rsplit("/", 1)[0]
    if not any(info.name == parent and info.isdir() for info, _ in members):
        raise Refused(f"the bundle has no {parent}/ directory")
    text = image_pin.render_pin(digest, image_pin.load_source()).encode()
    info = tarfile.TarInfo(image_pin.PIN_ARCNAME)
    info.size, info.mode, info.mtime = len(text), 0o644, 0
    rebuilt = _write_bundle([*members, (info, text)])
    bundle.write_bytes(rebuilt)
    installer.write_bytes(head + base64.encodebytes(rebuilt))
    check(bundle, installer, digest)


def check(bundle: Path, installer: Path, digest: str | None) -> None:
    data = bundle.read_bytes()
    if _split_installer(installer.read_bytes())[1] != data:
        raise Refused(f"{installer} does not embed {bundle}")
    text = _pin_member(_read_bundle(data))
    if digest is None:
        if text is not None:
            raise Refused(f"this release publishes no identity service image, yet its bundle holds "
                          f"{image_pin.PIN_ARCNAME}")
        print("The bundle pins no identity service image.")
        return
    if text is None:
        raise Refused(f"the bundle holds no {image_pin.PIN_ARCNAME}")
    shipped = image_pin.parse_pin(text.decode())
    if shipped.digest != digest or shipped.source != image_pin.load_source():
        raise Refused(f"the bundle pins {shipped.digest} from {shipped.source}, not the pushed {digest} "
                      f"from {image_pin.load_source()}")
    print(f"The bundle and the installer pin {image_pin.IDP_IMAGE_REPOSITORY}@{digest}.")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("gate", "tree"):
        sub.add_parser(name).add_argument("--tag", required=True)
    sub.add_parser("source")
    sub.add_parser("version").add_argument("--cargo", type=Path, required=True)
    p = sub.add_parser("labels")
    p.add_argument("--inspect", type=Path, required=True)
    p.add_argument("--cargo", type=Path, required=True)
    p = sub.add_parser("index")
    p.add_argument("--raw", type=Path, required=True)
    p.add_argument("--ref", required=True)
    p = sub.add_parser("provenance")
    p.add_argument("--builder", required=True)
    p.add_argument("--invocation", required=True)
    for name in ("pin", "check"):
        p = sub.add_parser(name)
        p.add_argument("--bundle", type=Path, required=True)
        p.add_argument("--installer", type=Path, required=True)
        if name == "pin":
            p.add_argument("--digest", required=True)
        else:
            which = p.add_mutually_exclusive_group(required=True)
            which.add_argument("--digest")
            which.add_argument("--none", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            print("true" if publishes_idp(args.tag) else "false")
        elif args.command == "tree":
            tree(args.tag)
        elif args.command == "source":
            source = image_pin.load_source()
            print(f"{source.repo}\t{source.tag}\t{source.commit}")
        elif args.command == "version":
            print(cargo_version(args.cargo))
        elif args.command == "labels":
            labels(args.inspect, args.cargo)
        elif args.command == "index":
            index(args.raw, args.ref)
        elif args.command == "provenance":
            print(json.dumps(provenance(args.builder, args.invocation), indent=1, sort_keys=True))
        elif args.command == "pin":
            pin(args.bundle, args.installer, args.digest)
        else:
            check(args.bundle, args.installer, args.digest)
    except (Refused, image_pin.PinError, OSError, ValueError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
