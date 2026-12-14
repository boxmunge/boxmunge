# SPDX-License-Identifier: Apache-2.0
"""The deploy window for a git install (deploy, promote, rollback): the
commit judged before it is checked out (deploy_window), and the files a
checkout keeps.

A checkout replaces tracked files only. Before a hook runs, check the
repo/ paths it names and their ancestors, independently of mount history,
as well as directories the replaced release mounted read-write. Files the
index does not track (ignored ones included) refuse the install until the
operator reviews and removes them; boxmunge never deletes them.
"""
from __future__ import annotations

import shlex
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from boxmunge.bundle import BUNDLE_SCRATCH
from boxmunge.commands.deploy_window import (
    WINDOW_ERRORS, held_binds, judge, refuse_before_install, refusal, window_failed,
)
from boxmunge.compose_mounts import path_within
from boxmunge.compose_own_files import (
    HeldWrite, pre_deploy_command, pre_deploy_files, writable_sources,
)
from boxmunge.compose_resolve import resolve_compose_config
from boxmunge.fs_nofollow import chmod_nofollow
from boxmunge.fs_tree import mkdir_nofollow, rmtree_nofollow
from boxmunge.git_slot import (
    has_untracked, head_sha, materialise, tracked_files, untracked_files,
)
from boxmunge.git_target import manifest_at, recorded_target
from boxmunge.manifest import load_manifest
from boxmunge.staging_copies import slot_made

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths
    from boxmunge.release_txn import InstallTxn

_SHOWN = 10


class CommitWindow(NamedTuple):
    writes: list[HeldWrite]   # deploy_window's refusals
    leftovers: list[str]      # untracked files to review, relative to repo/
    retired: tuple[str, ...]  # repo/-relative paths to recheck before the hook


@contextmanager
def commit_tree(paths: BoxPaths, project_name: str, sha: str) -> Iterator[Path]:
    """Commit `sha` materialised (git_slot.materialise) in root-private,
    disk-backed scratch (as a bundle is extracted: BUNDLE_SCRATCH), removed
    on exit."""
    if not BUNDLE_SCRATCH.is_dir():
        raise OSError(f"{BUNDLE_SCRATCH} is missing, so there is nowhere to check out "
                      f"{sha} for its checks. Recreate it as root (install -d -m 1777 "
                      f"{BUNDLE_SCRATCH}) and retry")
    scratch = Path(tempfile.mkdtemp(prefix="boxmunge-window-", dir=BUNDLE_SCRATCH))
    try:
        chmod_nofollow(scratch, 0o755)  # made 0700; as root, git runs as deploy below it
        release = scratch / "release"
        mkdir_nofollow(release)
        materialise(paths.project_dir(project_name), sha, release,
                    target=recorded_target(paths, project_name),
                    made=slot_made(paths, project_name))
        yield release
    finally:
        rmtree_nofollow(scratch)


def _repo_writable(paths: BoxPaths, project_name: str, tree: Path) -> set[str]:
    """The repo/-relative paths the release in `tree` mounts read-write."""
    model = resolve_compose_config(tree / "compose.yml", project_name)
    return {rel.removeprefix("repo/")
            for rel in writable_sources(model, tree, paths.project_dir(project_name))
            if path_within(rel, "repo") and rel != "repo"}


def _retired(paths: BoxPaths, project_name: str, replaced: str | None) -> tuple[str, ...]:
    """What the replaced release (commit `replaced`) mounted read-write in
    repo/, when the work tree holds any untracked file at all."""
    repo = paths.project_dir(project_name) / "repo"
    if replaced is None or not has_untracked(repo):
        return ()
    if head_sha(repo) == replaced:
        return tuple(sorted(_repo_writable(paths, project_name,
                                           paths.project_dir(project_name))))
    with commit_tree(paths, project_name, replaced) as tree:
        return tuple(sorted(_repo_writable(paths, project_name, tree)))


def _leftovers(paths: BoxPaths, project_name: str, tree: Path,
               retired: tuple[str, ...], found: list[str]) -> list[str]:
    """Keep hook paths strict; other current read-write mounts hold data."""
    kept = _repo_writable(paths, project_name, tree)
    hook_paths = _hook_repo_paths(tree, paths.project_dir(project_name))
    return [f for f in found
            if any(r == "." or path_within(f, r) for r in retired
                   if r in hook_paths or r not in kept)]


def _hook_repo_paths(tree: Path, project_dir: Path) -> tuple[str, ...]:
    """Hook paths and their ancestors inside repo/. Any path there reaches
    repo/ itself, so check the whole checkout, including sibling packages.
    A top-level hook's code also includes repo/."""
    hook = pre_deploy_command(load_manifest(tree / "manifest.yml"))
    for path in pre_deploy_files(hook, tree, project_dir):
        rel = str(path.relative_to(tree))
        if rel == "." or path_within(rel, "repo"):
            return (".",)
    return ()


def candidate_commit_window(paths: BoxPaths, project_name: str, sha: str,
                            candidate: Path | None, replaced: str | None, *,
                            hooked: bool) -> CommitWindow:
    """Commit `sha` judged before it is checked out: against the live
    containers' read-write mounts (deploy_window), and for untracked files
    in the hook's repo/ code paths and their ancestors, plus what `replaced`
    mounted read-write, when it has a pre_deploy hook (`hooked`; without one the
    host runs nothing from repo/, and the image build reads it inside the
    builder). A scratch checkout is made only when one is needed. Raises as
    deploy_window's checks do."""
    project_dir = paths.project_dir(project_name)
    repo = project_dir / "repo"
    held = held_binds(project_name)
    retired = _retired(paths, project_name, replaced) if hooked else ()
    if not held and not hooked:
        return CommitWindow([], [], retired)

    def code() -> list[str]:
        return [f"repo/{name}" for name in tracked_files(repo, sha)]

    def window(tree: Path) -> CommitWindow:
        checked = tuple(sorted(set(retired) | set(_hook_repo_paths(tree, project_dir))))
        found = untracked_files(repo, list(checked)) if checked else []
        writes = (judge(paths, project_name, held, tree,
                        load_manifest(tree / "manifest.yml"), code) if held else [])
        leftovers = _leftovers(paths, project_name, tree, checked, found) if found else []
        return CommitWindow(writes, leftovers, checked)
    if candidate is not None:
        return window(candidate)
    with commit_tree(paths, project_name, sha) as tree:
        return window(tree)


def installed_leftovers(paths: BoxPaths, project_name: str,
                        retired: tuple[str, ...]) -> list[str]:
    """The same untracked files, for the commit checked out in place."""
    if not retired:
        return []
    found = untracked_files(paths.project_dir(project_name) / "repo", list(retired))
    if not found:
        return []
    return _leftovers(paths, project_name, paths.project_dir(project_name), retired, found)


def leftover_refusal(what: str, command: str, repo: Path, leftovers: list[str],
                     retired: tuple[str, ...]) -> str:
    """Why `what` is refused for `leftovers`, and how to review them."""
    dirs = [r for r in retired if any(r == "." or path_within(f, r) for f in leftovers)]
    if "." in dirs:
        dirs = ["."]
    git = f"git -C {shlex.quote(str(repo))} clean"
    spec = " ".join(shlex.quote(f":(literal){d}") for d in dirs)
    more = f" and {len(leftovers) - _SHOWN} more" if len(leftovers) > _SHOWN else ""
    shown = ", ".join(f"repo/{f}" for f in leftovers[:_SHOWN]) + more
    review = f"`{git} -ndx -- {spec}` lists the untracked and ignored files."
    if "." not in dirs:
        review += f" It lists what `{git} -fdx -- {spec}` would remove."
    return (f"{what} would run its pre_deploy hook with files its commit does not have "
            f"in checked repo/ paths: {shown}. Hook code paths and their ancestors are "
            f"checked regardless of earlier mounts. A checkout keeps untracked and "
            f"ignored files, and boxmunge does not delete them. These directories may "
            f"hold data. Review the named files, then move them out of repo/ (data "
            f"belongs under data/), or delete them by name. Run as the deploy user "
            f"(git refuses, as root, a repository another user owns), {review} "
            f"Then run '{command}' again.")


def commit_refused(paths: BoxPaths, project_name: str, component: str,
                   txn: InstallTxn | None, sha: str, candidate: Path | None, what: str,
                   command: str, *, two_steps: bool = True) -> tuple[int | None, tuple[str, ...]]:
    """candidate_commit_window before `sha` is checked out, for the release
    whose containers run (`txn`'s replaced one, or HEAD): (the exit code
    of a refusal, reported, or None; the retired directories, for the check
    before the hook)."""
    repo = paths.project_dir(project_name) / "repo"
    try:
        replaced = txn.replaced_ref if txn is not None else head_sha(repo)
        manifest = (load_manifest(candidate / "manifest.yml") if candidate is not None
                    else manifest_at(repo, sha, recorded_target(paths, project_name)))
        window = candidate_commit_window(paths, project_name, sha, candidate, replaced,
                                         hooked=pre_deploy_command(manifest) is not None)
    except WINDOW_ERRORS as e:
        return window_failed(command, e), ()
    if window.writes:
        message = refusal(what, command, window.writes, two_steps=two_steps)
    elif window.leftovers:
        message = leftover_refusal(what, command, repo, window.leftovers, window.retired)
    else:
        return None, window.retired
    return (refuse_before_install(project_name, paths, component, txn, message),
            window.retired)
