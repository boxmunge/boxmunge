# SPDX-License-Identifier: Apache-2.0
"""Git-source v2's independent bare-mirror and pinned-tree primitives.

Not an automatic migration or a new deploy command. Existing projects and
pre_deploy execution keep their behavior. Callers must hold the source's
project lock and supply platform-controlled source/destination paths.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from boxmunge import git_slot
from boxmunge.commit_scripts import install_commit_scripts
from boxmunge.fs_nofollow import chmod_nofollow, mkdir_p_deploy
from boxmunge.fs_tree import symlink_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.git_slot import GitRefError
from boxmunge.git_target import GitTarget, LINKED_FILES, require_target_files

TIMEOUT = 180


def _bare(mirror: Path) -> None:
    result = git_slot._git(["rev-parse", "--is-bare-repository"], mirror, timeout=TIMEOUT)
    if result.returncode != 0 or result.stdout.strip() != "true":
        raise GitRefError("The source is not a readable bare mirror. Inspect its registration "
                          "and create a new mirror; do not convert a live checkout in place.")


def create_mirror(url: str, mirror: Path) -> None:
    """Create a fresh bare mirror, as deploy, with no inherited templates/hooks."""
    if os.path.lexists(mirror):
        raise GitRefError("Mirror destination already exists; inspect it and choose a new source directory.")
    mkdir_p_deploy(mirror.parent)
    result = git_slot._git(["clone", "-q", "--mirror", "--no-hardlinks", "--template=",
                            "--no-recurse-submodules", "--", url, str(mirror)],
                           mirror.parent, timeout=TIMEOUT)
    if result.returncode != 0:
        # Remote stderr can echo credentials and attacker-controlled text.
        raise GitRefError(f"Creating the source mirror failed (exit {result.returncode}). "
                          "Check repository access and the incomplete destination before retrying.")
    _bare(mirror)


def fetch(mirror: Path) -> None:
    _bare(mirror)
    result = git_slot._git(["fetch", "-q", "--prune", "--tags", "--no-recurse-submodules", "origin"],
                           mirror, timeout=TIMEOUT)
    if result.returncode != 0:
        raise GitRefError(f"Fetching the source mirror failed (exit {result.returncode}). "
                          "Check source access, retry the fetch, then resolve a fresh plan.")


def resolve(mirror: Path, ref: str) -> str:
    """One full SHA from the mirror's fetched refs; never a mutable name."""
    _bare(mirror)
    return git_slot.resolve_ref(mirror, ref, mirror=True)


@dataclass(frozen=True)
class PreparedRelease:
    """Persist sha as the release's ref; manifest is registration provenance."""
    sha: str
    manifest: str


def materialise(mirror: Path, sha: str, release: Path, *,
                target: GitTarget = GitTarget()) -> PreparedRelease:
    """An empty managed release gets its own detached repo and control links.

    Never copies project state, keys or secrets; never evaluates a host hook.
    Kept clones have neither alternates nor hardlinks to the mutable mirror.
    """
    _bare(mirror)
    git_slot._require_full_sha(sha, "materialise")
    require_target_files(mirror, sha, target)
    directory = open_dir_path(release)
    try:
        if os.listdir(directory):
            raise GitRefError("Release destination is not empty; choose a fresh managed release directory.")
    finally:
        os.close(directory)
    chmod_nofollow(release, 0o755)
    git_slot.clone_commit(mirror, sha, release / "repo", hardlinks=False, timeout=TIMEOUT)
    for name in LINKED_FILES:
        symlink_nofollow(target.link_text(name), release / name)
    install_commit_scripts(release, target)
    git_slot._refuse_escaping_links(release)
    return PreparedRelease(sha=sha, manifest=target.manifest)
