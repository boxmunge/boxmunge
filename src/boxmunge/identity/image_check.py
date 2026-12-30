# SPDX-License-Identifier: Apache-2.0
"""The identity service image a box runs: the release's pin, checked on the box.

The pin (image_pin.json, written into the signed release bundle by the
release workflow) names the image by digest. Before the image runs:

- it is pulled by digest only (Docker checks the content against it), or,
  for a rehearsal pin, it must already be in the image store as that ID;
- it must carry `niobiumm.contract` = image_pin.IDP_CONTRACT_LABEL and a
  version label;
- a release pin's digest must carry the keyless signature of this release's
  workflow (image_pin.verify_signature, the starter's identity).

Each failure refuses, naming the fix. What passed is recorded in root's
identity/service.json (the last VERIFIED_KEEP digests, each with its version
and when), so a later start of the same digest, or a rollback to a recent
one, needs no network. P6's health compares against the current release's
pin through service.pinned.

A `local_build: true` pin is accepted only on a rehearsal VM: a box whose
REHEARSAL_MARKER is a root-owned plain file nobody else can write. Its
signature check is skipped there; every other box refuses the pin outright.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.identity import host_paths
from boxmunge.identity.image_pin import (
    IDP_CONTRACT_LABEL, IDP_IMAGE_REPOSITORY, PIN_FILE, IdpPin, PinError, load_pin)

REHEARSAL_MARKER = Path("/etc/boxmunge-rehearsal-vm")
CONTRACT_LABEL, VERSION_LABEL = "niobiumm.contract", "org.opencontainers.image.version"
PULL_TIMEOUT = 300
VERIFIED_KEEP = 4     # a rollback to a recent pin needs no network
_ROW = {"digest": str, "version": str, "local_build": bool, "verified_at": str}


class ImageRefused(Exception):
    """The pinned identity service image can't run on this box: the message names the fix."""


@dataclass(frozen=True)
class Verified:
    digest: str
    version: str
    local_build: bool

    @property
    def reference(self) -> str:
        """What compose runs: a release image by repository and digest; a
        rehearsal build by its image ID (it has no registry digest)."""
        return self.digest if self.local_build else f"{IDP_IMAGE_REPOSITORY}@{self.digest}"


def is_rehearsal_box(marker: Path = REHEARSAL_MARKER) -> bool:
    try:
        st = os.lstat(marker)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


def box_pin(*, pin_file: Path = PIN_FILE, marker: Path = REHEARSAL_MARKER) -> IdpPin:
    """This release's pin, a rehearsal one only on a rehearsal VM. Raises ImageRefused."""
    try:
        return load_pin(pin_file, allow_local_build=is_rehearsal_box(marker))
    except PinError as exc:
        raise ImageRefused(f"The identity service image pin can't be used: {exc}") from exc


def _docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    from boxmunge.docker_run import docker_env
    try:
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout,
                              check=False, env=docker_env())
    except subprocess.TimeoutExpired as exc:
        raise ImageRefused(f"docker {args[0]} did not finish in {timeout:g} s. Check Docker, then retry.") from exc


def _inspect(ref: str) -> dict | None:
    result = _docker("image", "inspect", ref)
    if result.returncode:
        return None
    try:
        (doc,) = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        raise ImageRefused(f"docker image inspect {ref} returned unexpected output ({exc}). Check Docker, "
                           f"then retry.") from exc
    return doc


def _fetch(pin: IdpPin) -> dict:
    """The pinned image's inspect record, pulling a release image by digest when it isn't here."""
    if pin.local_build:
        doc = _inspect(pin.digest)
        if doc is None or doc.get("Id") != pin.digest:
            raise ImageRefused(f"The rehearsal identity service image {pin.digest} is not in this box's image "
                               f"store. Build or load it on this VM (its image ID must be the pinned digest), "
                               f"then retry.")
        return doc
    doc = _inspect(pin.reference)
    if doc is None:
        result = _docker("pull", pin.reference, timeout=PULL_TIMEOUT)
        if result.returncode:
            raise ImageRefused(f"The identity service image {pin.reference} could not be pulled "
                               f"({(result.stderr or '').strip()[-300:]}). Check the box's network and "
                               f"ghcr.io, then retry.")
        doc = _inspect(pin.reference)
    if doc is None or pin.reference not in (doc.get("RepoDigests") or []):
        raise ImageRefused(f"The image Docker holds for {pin.reference} does not carry that digest, so it was "
                           f"not used. Remove it (docker image rm {pin.reference}), then retry.")
    return doc


def _labels(doc: dict, pin: IdpPin) -> str:
    labels = (doc.get("Config") or {}).get("Labels") or {}
    contract = labels.get(CONTRACT_LABEL)
    if contract != IDP_CONTRACT_LABEL:
        raise ImageRefused(f"The identity service image {pin.digest} is labelled {CONTRACT_LABEL}={contract!r}, "
                           f"but this release speaks contract {IDP_CONTRACT_LABEL}, so it was not started. "
                           f"Install a boxmunge release whose pinned image matches it.")
    version = labels.get(VERSION_LABEL)
    if not isinstance(version, str) or not version:
        raise ImageRefused(f"The identity service image {pin.digest} has no {VERSION_LABEL} label, so it is not "
                           f"a niobiumm release build and was not started. Install a published release.")
    return version


def _signature(pin: IdpPin, release: str) -> None:
    from boxmunge.identity.image_pin import verify_signature
    from boxmunge.supply_chain.verify import VerifyError
    try:
        verify_signature(pin, release)
    except (VerifyError, PinError) as exc:
        raise ImageRefused(f"The identity service image {pin.reference} does not carry boxmunge {release}'s "
                           f"release signature ({exc}), so it was not started. Reinstall boxmunge {release} "
                           f"from its signed release, or report it.") from exc


def read_verified(paths) -> list[Verified]:
    """The last VERIFIED_KEEP images that passed every check here, oldest first."""
    return [Verified(row["digest"], row["version"], row["local_build"]) for row in _load(paths)["verified"]]


def _load(paths) -> dict:
    """The record: {"verified": [row, ...]}, oldest first, with any keys a later release added."""
    path = host_paths.service_state_file(paths)
    try:
        raw = path.read_bytes()   # root's 0600 file in root's 0711 identity/
    except FileNotFoundError:
        return {"verified": []}
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict) or not isinstance(doc.get("verified"), list):
            raise ValueError("it needs a list named verified")
        for row in doc["verified"]:
            wrong = [k for k, kind in _ROW.items() if not isinstance(row, dict) or type(row.get(k)) is not kind]
            if wrong:
                raise ValueError(f"an entry's {', '.join(wrong)} is missing or malformed")
        return doc
    except ValueError as exc:
        raise ImageRefused(f"{path} is not the record this release writes ({exc}). Remove it as root; the next "
                           f"start checks the image again.") from exc


def verified_for(paths, digest: str) -> Verified | None:
    """The record of `digest`, when it passed here among the last VERIFIED_KEEP."""
    return next((v for v in reversed(read_verified(paths)) if v.digest == digest), None)


def _record(paths, verified: Verified) -> None:
    from boxmunge.fileutil import atomic_write_bytes
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = _load(paths)
    rows = [row for row in doc["verified"] if row["digest"] != verified.digest]
    rows.append({"digest": verified.digest, "version": verified.version, "local_build": verified.local_build,
                 "verified_at": now})
    doc["verified"] = rows[-VERIFIED_KEEP:]
    atomic_write_bytes(host_paths.service_state_file(paths), (json.dumps(doc, indent=1) + "\n").encode(),
                       0o600, (os.geteuid(), os.getegid()), refuse_link=True)


def ensure_image(paths, pin: IdpPin, release: str) -> Verified:
    """The pinned image, present and checked. A digest checked before (and
    still in the image store) is not checked against the network again."""
    doc = _fetch(pin)
    version = _labels(doc, pin)
    verified = Verified(pin.digest, version, pin.local_build)
    if verified_for(paths, pin.digest) == verified:
        return verified
    if not pin.local_build:
        _signature(pin, release)
    _record(paths, verified)
    return verified
