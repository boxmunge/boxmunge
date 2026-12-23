# SPDX-License-Identifier: Apache-2.0
"""The base images boxmunge pulled for project builds, and their removal.

A build takes a digest-pinned base from this box's image store, and
build_local_images pulls one that is missing. Docker does not say who pulled
an image, so each such pull is recorded: one file per digest in
state/base-pulls/, written only when the image was absent just before
boxmunge's own pull. Every later build that takes the base stamps `used_at`
before it looks the image up. An image without a record (pulled before
0.14.1, by the owner, or by a pull whose record could not be written) is
never touched.

`remove_unused`, run by the nightly container-update as root, removes a
recorded base only when all of this holds:

- no build used it for UNUSED_FOR;
- its digest is in none of the records and files that say what a release, a
  rollback, staging, autofix, a plugin or the platform runs or builds on
  (_SOURCES). One that cannot be read stops the whole cleanup;
- no container, running or stopped, uses it;
- it has no tag and no other digest: with one, somebody else named it too,
  so its record is dropped and it is left alone for good.

It goes by its exact repository@digest and never with --force, so Docker's
own refusal is the last check.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge.docker_containers import local_image
from boxmunge.docker_run import DockerError, run
from boxmunge.fs_nofollow import read_text_nofollow_or_none, unlink_nofollow
from boxmunge.log import log_operation, log_warning
from boxmunge.state import StateError, read_state, write_state
from boxmunge.supply_chain.refs import parse_image_ref

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

UNUSED_FOR = timedelta(days=7)

# What names a digest still needed, under the box root. The projects come
# first: promote moves a slot's digests from there to state/deploy, so read
# in this order they are seen in one place or the other.
_SOURCES = (
    "projects/*/.releases/*/*.json",
    "projects/*/.releases/*/*.y*ml",
    "projects/*/*.y*ml",
    "state/deploy/*",
    "state/autofix/**/*",
    "state/image_pins/*",
    "state/container-updates/*",
    "state/supply-chain/**/*",
    "state/*.json",
    "config/*.y*ml",
    "config/*.json",
    "caddy/*.y*ml",
    "upgrade-root/*.json",
)

# Dockerfiles under a project, wherever its compose `build:` points: a
# no-follow walk, so a link never leads out of the project, bounded so a
# project with a huge tree cannot slow the nightly. It stops _DEPTH levels
# down (a build context deeper than that is not looked for) and never enters
# the directories that hold dependencies, VCS data or caches, which cannot
# hold a build context of their own.
_DEPTH = 4
_SKIP_DIRS = frozenset({"node_modules", ".git", ".venv", "venv", "__pycache__", ".cache",
                        ".tox", "data"})


def _dockerfiles(root: Path) -> list[Path]:
    found: list[Path] = []
    for project in sorted((root / "projects").glob("*")):
        if project.is_symlink() or not project.is_dir():
            continue
        for top, dirs, files in os.walk(project, followlinks=False):
            depth = len(Path(top).relative_to(project).parts)
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS) if depth < _DEPTH else []
            found += [Path(top) / f for f in sorted(files) if f.startswith("Dockerfile")]
    return found


def _record(paths: BoxPaths, digest: str) -> Path:
    return paths.base_pulls / f"{digest.removeprefix('sha256:')}.json"


def _exact(ref: str) -> tuple[str, str]:
    """(repository@digest, digest) of a digest-pinned reference."""
    name = parse_image_ref(ref)
    if name.digest is None:
        raise ValueError(f"{ref} names no digest")
    return name.by_digest(name.digest), name.digest


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def note_use(paths: BoxPaths, ref: str) -> None:
    """A build is about to take `ref`: stamp its record, if boxmunge pulled
    it. One that cannot be stamped is a warning, not a failed build: at worst
    the base is pulled again."""
    exact, digest = _exact(ref)
    path = _record(paths, digest)
    try:
        if record := read_state(path):
            write_state(path, {**record, "used_at": _now()})
    except (StateError, OSError) as e:
        log_warning("base-pulls", f"Could not record that a build uses {exact}: {e}", paths)


def note_pull(paths: BoxPaths, ref: str) -> None:
    """boxmunge just pulled `ref`, which this box did not have. A record that
    cannot be written costs only the cleanup: the base stays."""
    exact, digest = _exact(ref)
    now = _now()
    try:
        write_state(_record(paths, digest), {"ref": exact, "pulled_at": now, "used_at": now})
    except OSError as e:
        log_warning("base-pulls", f"Could not record that boxmunge pulled {exact}, so it is "
                    f"never removed as unused: {e}", paths)


def _load(path: Path) -> tuple[str, str, datetime]:
    """(repository@digest, digest, last use) of a record; StateError for one
    out of shape or under another digest's name."""
    record = read_state(path)
    try:
        exact, digest = _exact(record["ref"])
        used = datetime.fromisoformat(record["used_at"])
        if exact != record["ref"] or path.stem != digest.removeprefix("sha256:"):
            raise ValueError("it is not the record of its own digest")
        if used.tzinfo is None:
            raise ValueError("used_at has no time zone")
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise StateError(f"State file {path} is not a pulled base's record ({e}); remove it to "
                         "keep that image for good") from e
    return exact, digest, used


def _needed(paths: BoxPaths, digests: set[str]) -> set[str]:
    """Those of `digests` some source names. Raises OSError or ValueError
    for a source that cannot be read, or a .json that is not JSON."""
    wanted = {d.removeprefix("sha256:") for d in digests}
    found: set[str] = set()
    # Each pattern is listed just before it is read, never ahead: the order
    # (_SOURCES) is what makes a promote that moves a record safe.
    groups = [lambda p=p: sorted(paths.root.glob(p)) for p in _SOURCES]
    groups.insert(3, lambda: _dockerfiles(paths.root))   # after the projects' own files
    for group in groups:
        for path in group():
            if path.is_dir() and not path.is_symlink():
                continue
            text = read_text_nofollow_or_none(path)
            if text is None:   # gone since it was listed
                continue
            if path.suffix == ".json":
                try:
                    json.loads(text)
                except ValueError as e:
                    raise ValueError(f"{path} is not JSON: {e}") from e
            found |= {h for h in wanted if h in text}
    return {f"sha256:{h}" for h in found}


def _containers() -> tuple[set[str], str]:
    """The image IDs every container, running or stopped, was made from, and
    the image names they were made with, as one text."""
    ids = run(["docker", "ps", "-a", "-q", "--no-trunc"], capture=True).stdout.split()
    if not ids:
        return set(), ""
    result = run(["docker", "container", "inspect", "--format", "{{.Image}}\t{{.Config.Image}}",
                  *ids], capture=True, check=False)
    # A container removed since `ps` uses no image; any other error is one.
    errors = [e for e in result.stderr.splitlines() if e.strip() and "No such container" not in e]
    if result.returncode != 0 and errors:
        raise DockerError(f"docker container inspect failed: {'; '.join(errors)}")
    return {line.split("\t")[0] for line in result.stdout.splitlines()}, result.stdout


def _tags_and_size(ref: str) -> tuple[list[str], int]:
    out = run(["docker", "image", "inspect", "--format", "{{json .RepoTags}}\t{{.Size}}", ref],
              capture=True).stdout.strip()
    try:
        tags, size = out.split("\t")
        return json.loads(tags) or [], int(size)
    except ValueError as e:
        raise DockerError(f"docker image inspect {ref} returned unexpected output: {e}") from e


def _remove(paths: BoxPaths, path: Path, cutoff: datetime) -> str | None:
    """Remove one candidate, or settle its record; what was removed."""
    exact, digest, _ = _load(path)
    image = local_image(exact)
    if image is None:
        unlink_nofollow(path, missing_ok=True)
        return None
    ids, names = _containers()
    if image.image_id in ids or digest in names:
        return None
    tags, size = _tags_and_size(exact)
    if tags or {_exact(d)[0] for d in image.repo_digests} != {exact}:
        unlink_nofollow(path, missing_ok=True)
        log_operation("base-pulls", f"{exact} has another name on this box now, so boxmunge "
                      "no longer counts it as its own and leaves it", paths)
        return None
    if _load(path)[2] > cutoff:   # a build took it meanwhile
        return None
    # A source may have named it since the scan, and a source that cannot be
    # read now stops this removal (reported). A build can still lose its base
    # in the seconds between its image lookup and its export, after this
    # check; that build fails loudly before go-live and the next deploy
    # pulls the base again, so that window is accepted.
    if _needed(paths, {digest}):
        return None
    run(["docker", "image", "rm", exact], capture=True)
    unlink_nofollow(path, missing_ok=True)
    return f"{exact} (image size {size / 1e9:.1f} GB; layers other images share stay)"


def remove_unused(paths: BoxPaths, *, now: datetime | None = None) -> str | None:
    """Remove the recorded bases nothing needs; what went, or None. Raises
    after trying every candidate when one could not be judged or removed."""
    cutoff = (now or datetime.now(timezone.utc)) - UNUSED_FOR
    if not os.path.lexists(paths.base_pulls):
        return None
    removed: list[str] = []
    problems: list[str] = []
    old: dict[str, Path] = {}
    for path in sorted(paths.base_pulls.glob("*.json")):
        try:
            _, digest, used = _load(path)
        except StateError as e:
            problems.append(str(e))
        else:
            if used <= cutoff:
                old[digest] = path
    needed = _needed(paths, set(old)) if old else set()
    for digest, path in old.items():
        if digest in needed:
            continue
        try:
            if gone := _remove(paths, path, cutoff):
                removed.append(gone)
        except (DockerError, StateError, OSError, ValueError) as e:
            problems.append(str(e))
    said = f"Removed unused base images: {', '.join(removed)}" if removed else None
    if problems:
        raise DockerError("; ".join([*([said] if said else []), *problems]))
    return said
