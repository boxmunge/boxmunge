# SPDX-License-Identifier: Apache-2.0
"""The identity service's image: where it comes from and how a box trusts it.

`image_source.json` (committed) names the tungstenn-ng tag and commit a
release builds. The release workflow builds that commit, pushes the image to
IDP_IMAGE_REPOSITORY by digest only, signs the index digest keyless as the
release workflow of this release's tag (the dashboard starter's identity),
and writes `image_pin.json` into the release bundle before SHA256SUMS is
signed. So the digest is trusted because the signed release names it, and
the image's own signature is checked on top (verify_signature).

A pin with `local_build: true` is a rehearsal-only stand-in built by
scripts/build-idp-image.sh. It is refused unless the caller allows it, never
committed (tests/test_idp_image_pin.py) and never shipped (the release
checks the pin in its bundle).

Stdlib only at import: scripts/idp-release.py loads it in the release's
publish job, which runs no third-party Python.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

IDP_IMAGE_REPOSITORY = "ghcr.io/boxmunge/tungstenn-ng"
# The `tungstenn.contract` label an image must carry (contract v2).
IDP_CONTRACT_LABEL = "2"
# `tungstenn.build` on a release build; "test" marks a test-hooks build.
IDP_BUILD_LABEL = "release"

HERE = Path(__file__).resolve().parent
SOURCE_FILE = HERE / "image_source.json"
PIN_FILE = HERE / "image_pin.json"
# The pin's path inside a release bundle (Makefile: src/ ships under boxmunge/).
PIN_ARCNAME = "boxmunge/src/boxmunge/identity/image_pin.json"

RELEASE_ISSUER = "https://token.actions.githubusercontent.com"
RELEASE_REPOSITORY = "boxmunge/boxmunge"
_RELEASE_WORKFLOW = f"https://github.com/{RELEASE_REPOSITORY}/.github/workflows/release.yml"

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_RELEASE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")


class PinError(ValueError):
    """The image source or pin is missing or malformed; the message names the fix."""


@dataclass(frozen=True)
class ImageSource:
    repo: str
    tag: str
    commit: str

    def as_dict(self) -> dict:
        return {"repo": self.repo, "tag": self.tag, "commit": self.commit}


@dataclass(frozen=True)
class IdpPin:
    digest: str
    source: ImageSource
    local_build: bool = False

    @property
    def reference(self) -> str:
        return f"{IDP_IMAGE_REPOSITORY}@{self.digest}"


def _object(text: str, what: str, keys: set[str], optional: set[str] = frozenset()) -> dict:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise PinError(f"{what} is not JSON ({exc})") from None
    if not isinstance(doc, dict):
        raise PinError(f"{what} must be a JSON object")
    missing, extra = keys - doc.keys(), doc.keys() - keys - optional
    if missing or extra:
        raise PinError(f"{what} must hold exactly {sorted(keys)}"
                       + (f" (optionally {sorted(optional)})" if optional else "")
                       + f"; missing {sorted(missing)}, unexpected {sorted(extra)}")
    return doc


def _source(doc: object, what: str) -> ImageSource:
    if not isinstance(doc, dict) or doc.keys() != {"repo", "tag", "commit"}:
        raise PinError(f"{what} must hold exactly repo, tag and commit")
    for key, pattern in (("repo", _REPO), ("tag", _TAG), ("commit", _COMMIT)):
        value = doc[key]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise PinError(f"{what} {key} {value!r} is not valid"
                           + (" (a full 40-character commit id)" if key == "commit" else ""))
    return ImageSource(doc["repo"], doc["tag"], doc["commit"])


def parse_source(text: str) -> ImageSource:
    return _source(_object(text, "image_source.json", {"repo", "tag", "commit"}), "image_source.json")


def load_source(path: Path = SOURCE_FILE) -> ImageSource:
    return parse_source(path.read_text(encoding="utf-8"))


def parse_pin(text: str, *, allow_local_build: bool = False) -> IdpPin:
    """The pin in `text`. A `local_build` pin is refused unless allowed."""
    doc = _object(text, "image_pin.json", {"digest", "source"}, {"local_build"})
    digest = doc["digest"]
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise PinError(f"image_pin.json digest {digest!r} is not a sha256 digest")
    if "local_build" in doc and doc["local_build"] is not True:
        raise PinError("image_pin.json local_build must be true when present")
    local = "local_build" in doc
    if local and not allow_local_build:
        raise PinError("image_pin.json names a locally built identity service image (local_build). "
                       "Only a rehearsal box runs one; install a published release instead.")
    return IdpPin(digest, _source(doc["source"], "image_pin.json source"), local)


def load_pin(path: Path = PIN_FILE, *, allow_local_build: bool = False) -> IdpPin:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise PinError(f"{path} is missing: this release does not pin an identity service image. "
                       "Install a published 0.14.0 or later release.") from None
    return parse_pin(text, allow_local_build=allow_local_build)


def render_pin(digest: str, source: ImageSource) -> str:
    """The pin a release writes into its bundle (never `local_build`)."""
    text = json.dumps({"digest": digest, "source": source.as_dict()}, indent=2, sort_keys=True) + "\n"
    parse_pin(text)
    return text


def release_subject(version: str) -> str:
    """The exact certificate subject of release `version`'s workflow run."""
    if not isinstance(version, str) or not _RELEASE.fullmatch(version):
        raise PinError(f"{version!r} is not a release version (X.Y.Z or X.Y.Z-rc.N)")
    return f"{_RELEASE_WORKFLOW}@refs/tags/v{version}"


def release_identity(version: str):
    """The one signer an IdP image pinned by release `version` must carry."""
    from boxmunge.supply_chain.verify import Identity
    return Identity(RELEASE_ISSUER, "^" + re.escape(release_subject(version)) + "$",
                    IDP_IMAGE_REPOSITORY, RELEASE_REPOSITORY)


def verify_signature(pin: IdpPin, version: str) -> None:
    """Raise VerifyError unless the pinned digest carries release `version`'s
    keyless signature (the dashboard starter's identity, bound to one tag)."""
    from boxmunge.supply_chain.signatures import verify_identity
    verify_identity(release_identity(version), IDP_IMAGE_REPOSITORY, pin.digest)
