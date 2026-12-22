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
`recall` fails with a SeccompError when the digest has no record or a file is
missing or changed: the old image is never started on another image's profiles,
and never without the profile it ran with.
"""
from __future__ import annotations

import json
from pathlib import Path

from boxmunge.identity.seccomp import ROLES, SeccompError, host_file

RECORD = "seccomp-by-image.json"
KEEP = 2


def _load(root: Path) -> dict:
    path = root / RECORD
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))   # root's 0600 file in root's 0711 identity/
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise SeccompError(f"{path} can't be read ({exc}). It records the seccomp profiles of each identity "
                           f"service image; without it an image switch can't be rolled back safely.") from exc
    if not isinstance(doc, dict):
        raise SeccompError(f"{path} is not a map of image digest to profile files.")
    return doc


def remember(root: Path, digest: str, profiles: dict[str, bytes]) -> None:
    """Record that `digest` runs with `profiles` (already installed in `root`)."""
    from boxmunge.fileutil import atomic_write_text
    doc = _load(root)
    doc.pop(digest, None)
    doc[digest] = {role: host_file(root, role, content).name for role, content in profiles.items()}
    atomic_write_text(root / RECORD, json.dumps(dict(list(doc.items())[-KEEP:]), indent=1) + "\n", 0o600,
                      refuse_link=True)


def recall(root: Path, digest: str) -> dict[str, bytes]:
    """The profiles `digest` was started with, as installed ({} for Docker's default)."""
    doc = _load(root)
    if digest not in doc:
        raise SeccompError(f"No record of the seccomp profiles identity service image {digest[:19]}… ran with "
                           f"({root / RECORD}), so it can't be started again with them. Start the pinned image: "
                           f"sudo boxmunge-server upgrade --apply.")
    names = doc[digest]
    if not isinstance(names, dict) or (names and set(names) != set(ROLES)):
        raise SeccompError(f"{root / RECORD}: the profiles recorded for {digest[:19]}… are not one file per role.")
    out = {}
    for role, name in names.items():
        try:
            content = (root / name).read_bytes()
        except OSError as exc:
            raise SeccompError(f"The {role} seccomp profile {root / name} that identity service image "
                               f"{digest[:19]}… ran with is missing ({exc}).") from exc
        if host_file(root, role, content).name != name:
            raise SeccompError(f"The {role} seccomp profile {root / name} has changed since identity service "
                               f"image {digest[:19]}… was started with it.")
        out[role] = content
    return out
