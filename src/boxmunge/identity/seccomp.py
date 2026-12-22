# SPDX-License-Identifier: Apache-2.0
"""Per-role seccomp profiles for the identity service's containers.

tungstenn-ng measures one seccomp profile per role (front, signer, admin: the
compose `command:` values) on the image it builds. They are host files, not
in the image: boxmunge vendors them in `identity/seccomp/` beside the vendored
contract, with `profiles.json` naming the tungstenn-ng commit they were
measured on and one file per role:

    {"commit": "<40 hex>", "profiles": {"front": "front.json", "signer": "signer.json",
                                        "admin": "admin.json"}}

The commit must be the one the deployed image was built from (the box's
effective pin: a release pin's source is image_source.json, a rehearsal
`local_build` pin names its own), so the profiles always belong to that image. `security_opts` gives each role's compose
`security_opt`, and every state is explicit:

- no profiles.json: none are vendored for this pin, so every role runs with
  no-new-privileges and Docker's default seccomp profile;
- profiles.json on amd64: each role also gets `seccomp=<absolute path>`
  (Docker reads the file on the host). A listed profile that is missing, a
  role with none, or a manifest of another commit fails the render;
- profiles.json on another architecture: the profiles are measured on amd64
  only, so Docker's default, as with none vendored.
"""
from __future__ import annotations

import json
import platform
from pathlib import Path

ROLES = ("signer", "admin", "front")
NO_NEW_PRIVILEGES = "no-new-privileges:true"
DIRECTORY = Path(__file__).resolve().parent / "seccomp"
MANIFEST = "profiles.json"
MEASURED_MACHINES = frozenset({"x86_64", "amd64"})


class SeccompError(ValueError):
    """The vendored profiles can't be used as they are: the message names the fix."""


def _source_commit() -> str:
    """The tungstenn-ng commit of the image this box deploys: its effective pin's source.
    A release pin's source is image_source.json (the release writes it so), so a release
    pin naming another commit is refused; only a rehearsal `local_build` pin may differ."""
    from boxmunge.identity.image_check import box_pin
    from boxmunge.identity.image_pin import load_source
    pin, release = box_pin(), load_source()
    if not pin.local_build and pin.source != release:
        raise SeccompError(f"The identity service image pin names tungstenn-ng {pin.source.commit[:12]}, but "
                           f"this release builds it from {release.commit[:12]} (image_source.json). Install a "
                           f"published release; its pin and source agree.")
    return pin.source.commit


def _manifest(directory: Path) -> dict | None:
    path = directory / MANIFEST
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise SeccompError(f"{path} can't be read ({exc}). Re-vendor the identity service's seccomp profiles "
                           f"from tungstenn-ng, or remove the file to run Docker's default profile.") from exc
    profiles = doc.get("profiles") if isinstance(doc, dict) else None
    if (not isinstance(doc, dict) or set(doc) != {"commit", "profiles"} or not isinstance(doc["commit"], str)
            or not isinstance(profiles, dict) or set(profiles) != set(ROLES)
            or not all(isinstance(v, str) and v and "/" not in v for v in profiles.values())):
        raise SeccompError(f"{path} is not {{commit, profiles: {{{', '.join(ROLES)}: <file name>}}}}. Re-vendor "
                           f"the identity service's seccomp profiles from tungstenn-ng.")
    return doc


def security_opts(*, directory: Path | None = None, machine: str | None = None,
                  source_commit=None) -> dict[str, list[str]]:
    """Each role's compose security_opt (this release's vendored set, this host's
    architecture, unless given). Raises SeccompError (see the module)."""
    directory = directory or DIRECTORY
    doc = _manifest(directory)
    if doc is None or (machine or platform.machine()) not in MEASURED_MACHINES:
        return {role: [NO_NEW_PRIVILEGES] for role in ROLES}
    pinned = (source_commit or _source_commit)()
    if doc["commit"] != pinned:
        raise SeccompError(f"The vendored seccomp profiles were measured on tungstenn-ng {doc['commit'][:12]}, "
                           f"but the identity service image deployed here is built from {pinned[:12]}. Re-vendor the "
                           f"profiles from {pinned[:12]}.")
    out = {}
    for role in ROLES:
        path = (directory / doc["profiles"][role]).resolve()
        if not path.is_file():
            raise SeccompError(f"The {role} seccomp profile {path} that {directory / MANIFEST} lists is missing. "
                               f"Re-vendor the identity service's seccomp profiles.")
        out[role] = [NO_NEW_PRIVILEGES, f"seccomp={path}"]
    return out
