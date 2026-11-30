# SPDX-License-Identifier: Apache-2.0
"""Images across the store switch: one tar per image, every load verified.

One image per tar matters: an unloadable image aborts the load of a whole
tar, and the images after it in that tar are never loaded (E20). A tar is
written under a temporary name, synced, renamed into place and its
directory synced before the journal says `saved`, so a resumed save never
trusts a partial tar. Image IDs differ between the stores, so the journal
maps old to new.

docker load restores an image's tags but never its digests. Two kinds of
reference are pulled again by digest after the load, each once
(journalled), and never by a tag:

- the `name@sha256:...` a container runs an image by (as IMAGES.md advises
  for a base): its layers are loaded, so only the manifest comes from the
  registry, and the digest proves the content;
- each `<repository>@<approved digest>` the ledgers approve for a service
  the bring-up will start, and Caddy's (pull_approved): the start runs it
  with no pull, and digest drift needs it in the store. A project the
  bring-up leaves down (paused, quarantined, stopped by the health
  monitor) is not pulled during the downtime: a paused one's `resume`
  pulls its digests, and the others' are pulled after the bring-up
  (pull_left_down), a failure reported for that project alone.

On a graph-driver store a reference the store already resolves is not
pulled (a load restores no digest, so it resolves only when it is really
there: the rollback onto the kept old store runs offline). On the
containerd store a loaded image can carry a local repo digest, which
identifies nothing, so every reference is pulled.
"""
from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from boxmunge.docker_run import DockerError, run as _run
from boxmunge.fileutil import fsync_dir
from boxmunge.state import StateError
from boxmunge.supply_chain.caddy_digest import TARGET as CADDY_TARGET
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.userns.inventory import CONTAINERD_STORE, ImageEntry
from boxmunge.userns.journal import Journal

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from boxmunge.paths import BoxPaths

IMAGES_DIR = Path("/var/lib/boxmunge-userns/images")
_TIMEOUT = 3600


class ImageError(Exception):
    """An image could not be saved or loaded as inventoried."""


def _root_only_dir(path: Path) -> None:
    try:
        path.mkdir(mode=0o700)
        fsync_dir(path.parent)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise ImageError(f"{path} must be a directory owned by uid {os.geteuid()}, mode 0700")


def ensure_dir(path: Path) -> None:
    """`path` and its parent, root-only (the parent is boxmunge's own)."""
    _root_only_dir(path.parent)
    _root_only_dir(path)


def tar_path(directory: Path, image_id: str) -> Path:
    return directory / f"{image_id.removeprefix('sha256:')}.tar"


def image_id(ref: str) -> str:
    out = _run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], capture=True).stdout
    found = out.strip()
    if not found.startswith("sha256:"):
        raise ImageError(f"docker image inspect {ref} reports image ID {found!r}")
    return found


def save_all(images: list[ImageEntry], journal: Journal, directory: Path,
             save: Callable[[], None], prefix: str = "image") -> None:
    ensure_dir(directory)
    for img in images:
        key = f"{prefix}:{img.id}"
        if not img.carried or journal.items.get(key) in ("saved", "loaded"):
            continue
        tar = tar_path(directory, img.id)
        partial = tar.with_suffix(".partial")
        _run(["docker", "save", "-o", str(partial), *(img.tags or [img.id])], capture=True,
             timeout=_TIMEOUT)
        fd = os.open(partial, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(partial, tar)
        fsync_dir(directory)
        journal.items[key] = "saved"
        save()


def _loaded_id(output: str, img: ImageEntry) -> str:
    if img.tags:
        ids = {tag: image_id(tag) for tag in img.tags}
        if len(set(ids.values())) != 1:
            raise ImageError(f"after loading {img.id[:19]} its tags name different images: {ids}")
        return next(iter(ids.values()))
    found = [line.split(":", 1)[1].strip() for line in output.splitlines()
             if line.startswith("Loaded image ID:")]
    if len(found) != 1:
        raise ImageError(f"loading {img.id[:19]} did not report one image ID: {output!r}")
    return found[0]


def _resolves(ref: str) -> bool:
    try:
        image_id(ref)
    except DockerError:
        return False
    return True


def load_all(images: list[ImageEntry], journal: Journal, directory: Path,
             save: Callable[[], None], prefix: str = "image") -> None:
    for img in images:
        key = f"{prefix}:{img.id}"
        if not img.carried:
            continue
        if journal.items.get(key) != "loaded":
            if journal.items.get(key) != "saved":
                raise ImageError(f"image {', '.join(img.tags or img.refs)} was never saved; "
                                 f"nothing to load")
            out = _run(["docker", "load", "-q", "-i", str(tar_path(directory, img.id))],
                       capture=True, timeout=_TIMEOUT).stdout
            journal.image_map[img.id] = _loaded_id(out, img)
            journal.items[key] = "loaded"
            save()
        for ref in img.refs:
            _pull_by_digest(ref, journal, save, prefix,
                            missing="Its layers are loaded; once the registry answers")


def approved_refs(paths: BoxPaths, starting: Mapping[str, Sequence[str] | None], *,
                  caddy: bool = True) -> list[str]:
    """`<repository>@<approved digest>` of each service of `starting`
    (project -> the services the bring-up starts; None: every service) its
    ledger approved, and Caddy's (`caddy`). Raises ImageError for a ledger
    that cannot be read: the images it approves would go unpulled."""
    refs: set[str] = set()
    targets = [*starting.items(), *([(CADDY_TARGET, None)] if caddy else [])]
    for target, services in targets:
        try:
            ledger = read_ledger(paths, target)
        except StateError as e:
            raise ImageError(f"the approved digests to pull again are unknown: {e}. Fix or "
                             f"restore that file, then run the same command again") from e
        refs.update(f"{e.repository}@{e.approved.digest}"
                    for svc, e in ledger.services.items()
                    if e.approved is not None and (services is None or svc in services))
    return sorted(refs)


def pull_approved(paths: BoxPaths, starting: Mapping[str, Sequence[str]], journal: Journal,
                  save: Callable[[], None], prefix: str = "image") -> None:
    """After load_all: pull each approved digest the bring-up will start
    (approved_refs), by that digest, each once (journalled)."""
    for ref in approved_refs(paths, starting):
        _pull_by_digest(ref, journal, save, prefix,
                        missing="The start runs it and pulls nothing; once the registry "
                                "answers")


def pull_left_down(paths: BoxPaths, left: Mapping[str, str], results: dict[str, str],
                   journal: Journal, save: Callable[[], None], *, project_prefix: str,
                   prefix: str = "image") -> dict[str, str]:
    """After the bring-up: pull the approved digests of each project it left
    down (`left`: project -> why) other than a paused one, whose `resume`
    pulls them: `recover` and `security resume` start with no pull. A
    failure is that project's alone: said loudly (stderr, its line in
    `results` and in the journal, which the final report carries), never a
    raise that would stop the box coming back. Returns `results`."""
    for project, why in sorted(left.items()):
        if why == "paused":
            continue
        try:
            for ref in approved_refs(paths, {project: None}, caddy=False):
                _pull_by_digest(ref, journal, save, prefix,
                                missing="Nothing starts it until it is pulled; once the "
                                        "registry answers")
        except ImageError as e:
            line = (f"{results.get(project, f'left {why}')}; its approved images are not "
                    f"all in the store, so it cannot start until they are: {e}")
            print(f"ERROR: {project}: {line}", file=sys.stderr)
            results[project] = line
            journal.items[f"{project_prefix}:{project}"] = line
            save()
    return results


def _containerd(journal: Journal) -> bool:
    try:
        return journal.prior_store["driver_type"] == CONTAINERD_STORE
    except KeyError as e:
        raise ImageError(f"the journal records no store type (prior_store {journal.prior_store!r})"
                         f": cannot tell whether a resolving digest identifies the image") from e


def _pull_by_digest(ref: str, journal: Journal, save: Callable[[], None], prefix: str, *,
                    missing: str) -> None:
    key = f"{prefix}-ref:{ref}"
    if journal.items.get(key) == "pulled":
        return
    try:
        digest = parse_image_ref(ref).digest
    except ValueError as e:
        raise ImageError(f"{ref} is not an image reference: {e}") from e
    if digest is None:
        raise ImageError(f"{ref} is not a reference by digest; a pull by tag would run "
                         f"whatever the tag names now")
    if not _containerd(journal) and _resolves(ref):
        return
    try:
        _run(["docker", "pull", "-q", ref], capture=True, timeout=_TIMEOUT)
    except DockerError as e:
        text = str(e)
        if "429" in text or "toomanyrequests" in text.lower():
            raise ImageError(f"{ref} must be pulled again by its digest (docker load keeps "
                             f"no digests): rate limited by {parse_image_ref(ref).registry}; "
                             f"wait and run the same command again ({text})") from e
        raise ImageError(f"{ref} must be pulled again by its digest (docker load keeps "
                         f"no digests) and the pull failed: {text}. {missing}, run the "
                         f"same command again") from e
    if not _resolves(ref):
        raise ImageError(f"{ref} was pulled but does not resolve")
    journal.items[key] = "pulled"
    save()


def remove_tars(directory: Path) -> None:
    if directory.is_symlink():
        raise ImageError(f"{directory} is a symlink; refusing to remove through it")
    if directory.exists():
        shutil.rmtree(directory)
