# SPDX-License-Identifier: Apache-2.0
"""Refuse to install or run a release while a live container of the
release it replaces can write what the host runs from it.

A deploy, promote or rollback installs the release's files, builds its
images and runs its pre_deploy hook while the replaced release's
containers keep running: `compose up` replaces them last. The own-file
rules (compose_own_files) judge the mounts of the release being
installed; this judges the read-write mounts the live containers (and
staging's) hold (compose_own_files.held_write_problems).

The release is judged before anything of it is installed (`candidate_*`),
so a refusal leaves the project as it was. It is judged again in place
before the build of a resumed install and just before the hook, since a
container can start again meanwhile (a daemon restart); an install open
when one is found goes back before `installed` (release_txn.rewind_install),
so the next run installs the release's files again instead of trusting
what is on disk.
"""
from __future__ import annotations

import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.compose_own_files import (
    HeldWrite, held_write_problems, pre_deploy_command, pre_deploy_files,
)
from boxmunge.compose_references import walk_references
from boxmunge.compose_resolve import model_env_files, resolve_compose_config
from boxmunge.fs_nofollow import chmod_nofollow
from boxmunge.fs_tree import mkdir_nofollow
from boxmunge.git_slot import head_sha, materialise, tracked_files
from boxmunge.manifest import load_manifest
from boxmunge.release import live_code_entries, project_data_dirs
from boxmunge.staging_copies import slot_made

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

Held = list[tuple[str, str, str]]


def _held(project_name: str) -> Held:
    return [(b.service, b.container, b.source)
            for compose_project in (project_name, f"{project_name}-staging")
            for b in docker_containers.writable_binds_held(compose_project)]


def _judge(paths: BoxPaths, project_name: str, held: Held, tree: Path,
           manifest: dict[str, Any], code: Callable[[], list[str]]) -> list[HeldWrite]:
    """`held` against the release in `tree` (laid out as the project
    directory, which it may be); `code` its project-relative code."""
    project_dir = paths.project_dir(project_name)
    compose = tree / "compose.yml"
    _, read_files = walk_references(compose, (tree, project_dir))
    model = resolve_compose_config(compose, project_name)
    hook = pre_deploy_command(manifest)
    return held_write_problems(
        held, model, tree, project_dir, [*read_files, *model_env_files(model, tree)],
        pre_deploy_files(hook, tree, project_dir), code() if hook else [])


# Each raises DockerError, ComposeResolveError, ManifestError, OSError or
# ValueError (GitRefError, ReleaseStateError, a pre_deploy command shlex
# cannot split) when what the containers could change cannot be told.

def installed_writes(paths: BoxPaths, project_name: str,
                     manifest: dict[str, Any]) -> list[HeldWrite]:
    """What a live container could change of the release installed in the
    project directory."""
    held = _held(project_name)
    if not held:
        return []
    project_dir = paths.project_dir(project_name)
    return _judge(paths, project_name, held, project_dir, manifest,
                  lambda: _installed_code(project_dir))


def candidate_tree_writes(paths: BoxPaths, project_name: str, tree: Path,
                          manifest: dict[str, Any]) -> list[HeldWrite]:
    """The same for a bundle-shaped release `tree` before it is installed."""
    held = _held(project_name)
    if not held:
        return []
    project_dir = paths.project_dir(project_name)

    def code() -> list[str]:
        state = project_data_dirs(project_dir, tree).box_state()
        return sorted(e.name for e in tree.iterdir() if e.name not in state)
    return _judge(paths, project_name, held, tree, manifest, code)


def candidate_commit_writes(paths: BoxPaths, project_name: str, sha: str,
                            candidate: Path | None = None) -> list[HeldWrite]:
    """The same for commit `sha` of a git project before it is checked out:
    from `candidate` (the commit already materialised), or a scratch clone
    made only when a live container holds a read-write mount."""
    held = _held(project_name)
    if not held:
        return []
    project_dir = paths.project_dir(project_name)

    def code() -> list[str]:
        return [f"repo/{name}" for name in tracked_files(project_dir / "repo", sha)]
    if candidate is not None:
        return _judge(paths, project_name, held, candidate,
                      load_manifest(candidate / "manifest.yml"), code)
    # Root-private scratch, as the isolation proof's (git_deploy.prove_disjoint_git).
    with tempfile.TemporaryDirectory(prefix="boxmunge-window-") as scratch:
        chmod_nofollow(Path(scratch), 0o755)  # made 0700; as root, git runs as deploy
        release = Path(scratch) / "release"
        mkdir_nofollow(release)
        materialise(project_dir, sha, release, made=slot_made(paths, project_name))
        return _judge(paths, project_name, held, release,
                      load_manifest(release / "manifest.yml"), code)


def _installed_code(project_dir: Path) -> list[str]:
    """The installed release's code, project-relative: a git project's
    tracked files, a bundle's code entries (release.live_code_entries)."""
    repo = project_dir / "repo"
    if repo.exists():
        return [f"repo/{name}" for name in tracked_files(repo, head_sha(repo))]
    return [entry.name for entry in live_code_entries(project_dir)]


def _lines(writes: list[HeldWrite]) -> str:
    return "\n".join(
        f"- service {w.service} (container {w.container}) is running with {w.source} "
        f"mounted read-write, which overlaps {w.hit}: {w.why}." for w in writes)


def refusal(what: str, command: str, writes: list[HeldWrite], *,
            installed: bool = False, two_steps: bool = True) -> str:
    """Why `what` (a release, a rollback) is refused, and the way out:
    stop the named containers, then `command` again."""
    stop = "docker stop " + " ".join(dict.fromkeys(w.container for w in writes))
    done = ("Its files were installed while that container could write them, so the "
            "next run installs them again. " if installed else "Nothing was installed. ")
    steps = (" Or release it in two steps: first a release that no longer mounts that "
             "path read-write, then this one." if two_steps else "")
    return (f"{what} would have the host run or read files that a running container can "
            f"change; the running containers are replaced only at its `compose up`, after "
            f"its image build and pre_deploy hook:\n{_lines(writes)}\n{done}boxmunge does "
            f"not stop the container itself: stop it (`{stop}`), then run '{command}' "
            f"again.{steps}")
