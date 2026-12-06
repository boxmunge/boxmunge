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

import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.compose_own_files import (
    HeldWrite, held_write_problems, pre_deploy_command, pre_deploy_files,
)
from boxmunge.compose_references import walk_references
from boxmunge.compose_resolve import (
    ComposeResolveError, model_env_files, resolve_compose_config,
)
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.docker_run import DockerError
from boxmunge.git_slot import head_sha, tracked_files
from boxmunge.git_target import recorded_target
from boxmunge.log import log_error
from boxmunge.manifest import ManifestError
from boxmunge.release import live_code_entries, project_data_dirs
from boxmunge.release_txn import InstallTxn, rewind_install
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

Held = list[tuple[str, str, str]]
# What a check of the window raises when it cannot tell (see below).
WINDOW_ERRORS = (DockerError, ComposeResolveError, ManifestError, OSError, ValueError,
                 StateError)


def held_binds(project_name: str) -> Held:
    """(service, container, source) of each read-write bind mount the live
    containers of production and staging hold."""
    return [(b.service, b.container, b.source)
            for compose_project in (project_name, f"{project_name}-staging")
            for b in docker_containers.writable_binds_held(compose_project)]


def judge(paths: BoxPaths, project_name: str, held: Held, tree: Path,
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
        pre_deploy_files(hook, tree, project_dir), code() if hook else [],
        target=recorded_target(paths, project_name))


# Each raises DockerError, ComposeResolveError, ManifestError, OSError,
# ValueError (GitRefError, ReleaseStateError, a pre_deploy command shlex
# cannot split) or StateError (a recorded git_manifest that is not valid)
# when what the containers could change cannot be told.

def installed_writes(paths: BoxPaths, project_name: str,
                     manifest: dict[str, Any]) -> list[HeldWrite]:
    """What a live container could change of the release installed in the
    project directory."""
    held = held_binds(project_name)
    if not held:
        return []
    project_dir = paths.project_dir(project_name)
    return judge(paths, project_name, held, project_dir, manifest,
                  lambda: _installed_code(project_dir))


def candidate_tree_writes(paths: BoxPaths, project_name: str, tree: Path,
                          manifest: dict[str, Any]) -> list[HeldWrite]:
    """The same for a bundle-shaped release `tree` before it is installed."""
    held = held_binds(project_name)
    if not held:
        return []
    project_dir = paths.project_dir(project_name)

    def code() -> list[str]:
        state = project_data_dirs(project_dir, tree).box_state()
        return sorted(e.name for e in tree.iterdir() if e.name not in state)
    return judge(paths, project_name, held, tree, manifest, code)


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
            installed: bool = False, hook_ran: bool = False, switched: bool = False,
            two_steps: bool = True) -> str:
    """Why `what` (a release, a rollback) is refused, and the way out:
    stop the named containers, then `command` again. `installed`: its files
    are in place already; `hook_ran`: its pre_deploy hook ran from them;
    `switched`: it reached its switch, where it cannot be installed again."""
    stop = "docker stop " + " ".join(dict.fromkeys(w.container for w in writes))
    head = (f"{what} would have the host run or read files that a running container can "
            f"change; the running containers are replaced only at its `compose up`, after "
            f"its image build and pre_deploy hook:\n{_lines(writes)}\n")
    if switched:
        return (head + f"It reached its switch (its hook ran, and its containers may have "
                f"started), so it is not installed again. boxmunge does not stop the "
                f"container itself: stop it (`{stop}`), then deploy another release or "
                f"roll back.")
    if hook_ran:
        return (head + f"Its pre_deploy hook already ran from files that container could "
                f"write, so the files on disk are not run again: the next run installs "
                f"them first. boxmunge does not stop the container itself: stop it "
                f"(`{stop}`), then either run '{command}' again with the release still "
                f"available to install (upload a bundle again), deploy another release, "
                f"or roll back.")
    done = ("Its files were installed while that container could write them, so the "
            "next run installs them again. " if installed else "Nothing was installed. ")
    steps = (" Or release it in two steps: first a release that no longer mounts that "
             "path read-write, then this one." if two_steps else "")
    return (head + f"{done}boxmunge does not stop the container itself: stop it "
            f"(`{stop}`), then run '{command}' again.{steps}")


def window_failed(command: str, e: Exception) -> int:
    """A check before the install could not tell (WINDOW_ERRORS): reported."""
    print(f"ERROR: Checking the running containers' read-write mounts failed: {e}. "
          f"Nothing was installed; run '{command}' again once the cause is fixed.",
          file=sys.stderr)
    return 1


def refuse_before_install(project_name: str, paths: BoxPaths, component: str,
                          txn: InstallTxn | None, message: str) -> int:
    """Report a refusal judged before anything of the release is installed.
    An open install whose files are in place (`txn`, before `switching`) is
    sent back to install them again (release_txn.rewind_install): a writer
    found now could have changed them."""
    try:
        if txn is not None and not txn.reached("switching"):
            rewind_install(paths, project_name, txn)
    except (OSError, ReleaseStateError) as e:
        message += f" Recording that the open install must install its files again failed: {e}."
    print(f"ERROR: {message}", file=sys.stderr)
    log_error(component, message, paths, project=project_name)
    return 1
