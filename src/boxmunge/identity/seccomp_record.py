# SPDX-License-Identifier: Apache-2.0
"""Which seccomp profiles each identity image was started with.

Profiles belong to the image they were measured on, but a release vendors one
set: after a switch, the image to put back (a failed new image, or a release
rollback away from the running one) needs the set it ran with, not this
release's. So every compose render records, in identity/seccomp-by-image.json,
the profile files it named for its image digest ({} when Docker's default
applies):

    {"sha256:<digest>": {"signer": "seccomp-signer-<hash>.json", "admin": ..., "front": ...}}

The files are the content-named copies seccomp.install already keeps in identity/,
so nothing is copied twice. Only the two newest images are kept (the running
one and the one before it); an interrupted switch leaves both recorded.
The image being switched away from is never evicted (`protect`), so a later
release's render can't push out the entry its fallback needs.

Every image's key is a sha256 digest, a rehearsal build's too (its image ID).
Keys a later release added are kept: a top-level one that is not a digest is not
an image, and one inside an entry stays as long as the entry's files do.

`remember` never blocks a start: a damaged record is replaced by a fresh one with a
warning. `recall` is strict and fails with a SeccompError when the digest has no record or a file is
missing or changed: the old image is never started on another image's profiles,
and never without the profile it ran with.
"""
from __future__ import annotations

import json
from boxmunge.identity import host_paths
from boxmunge.identity.seccomp import ROLES, SeccompError, host_file

RECORD = "seccomp-by-image.json"
KEEP = 2
REINSTALL = ("Deleting the file doesn't bring that image's entry back; install the release that ran the "
             "image (its start records the profiles again), or start a release whose image starts.")


def _path(paths):
    return host_paths.identity_root(paths) / RECORD


def _load(paths) -> dict:
    path = _path(paths)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))   # root's 0600 file in root's 0711 identity/
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise SeccompError(f"{path} can't be read ({exc}), so the seccomp profiles of the old identity service "
                           f"image are unknown. {REINSTALL}") from exc
    if not isinstance(doc, dict):
        raise SeccompError(f"{path} is not a map of image digest to profile files. {REINSTALL}")
    return doc


def remember(paths, digest: str, profiles: dict[str, bytes], protect: str | None = None) -> None:
    """Record that `digest` runs with `profiles` (already installed in identity/). `protect`, the
    digest being switched away from, is kept when the record is full."""
    from boxmunge.fileutil import atomic_write_text
    from boxmunge.log import log_warning
    root = host_paths.identity_root(paths)
    try:
        doc = _load(paths)
    except SeccompError as exc:
        log_warning("identity", f"{exc} Starting a fresh record: rolling back to an earlier identity service "
                                f"image is unprotected until that image has been started again.", paths)
        doc = {}
    before = doc.pop(digest, None)
    files = {role: host_file(root, role, content).name for role, content in profiles.items()}
    same = isinstance(before, dict) and {r: before[r] for r in ROLES if r in before} == files
    doc[digest] = before if same else files
    images = [d for d in doc if d.startswith("sha256:")]
    while len(images) > KEEP:
        oldest = next(d for d in images if d not in (digest, protect))
        images.remove(oldest)
        del doc[oldest]
    atomic_write_text(_path(paths), json.dumps(doc, indent=1) + "\n", 0o600, refuse_link=True)


def recall(paths, digest: str) -> dict[str, bytes]:
    """The profiles `digest` was started with, as installed ({} for Docker's default)."""
    root = host_paths.identity_root(paths)
    doc = _load(paths)
    if digest not in doc:
        raise SeccompError(f"No record of the seccomp profiles identity service image {digest[:19]}… ran with "
                           f"({_path(paths)}), so it can't be started again with them. {REINSTALL}")
    names = doc[digest]
    if not isinstance(names, dict) or (names and not set(ROLES) <= set(names)):
        raise SeccompError(f"{_path(paths)}: the profiles recorded for {digest[:19]}… are not one file per role. "
                           f"{REINSTALL}")
    out = {}
    for role in ROLES if names else ():
        name = names[role]
        try:
            content = (root / name).read_bytes()
        except OSError as exc:
            raise SeccompError(f"The {role} seccomp profile {root / name} that identity service image "
                               f"{digest[:19]}… ran with is missing ({exc}). {REINSTALL}") from exc
        if host_file(root, role, content).name != name:
            raise SeccompError(f"The {role} seccomp profile {root / name} has changed since identity service "
                               f"image {digest[:19]}… was started with it. {REINSTALL}")
        out[role] = content
    return out
