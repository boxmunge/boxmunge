# SPDX-License-Identifier: Apache-2.0
"""Refuse to run an installed release's host code while a live container of
the release it replaces can write it.

A deploy, promote or rollback installs the release's files, builds its
images and runs its pre_deploy hook while the replaced release's
containers keep running: `compose up` replaces them last. The own-file
rules (compose_own_files) judge the mounts of the release being
installed; this judges the read-write mounts the live containers (and
staging's) hold. One over a file the host runs or reads in that window
(compose_own_files.held_write_problems) refuses the release before any of
it runs. Nothing else starts a container of the project while the install
is open, so one check before the build holds until `compose up`.
"""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import docker_containers
from boxmunge.compose_own_files import (
    HeldWrite, held_write_problems, pre_deploy_command, pre_deploy_files,
)
from boxmunge.compose_references import walk_references
from boxmunge.compose_resolve import model_env_files, resolve_deployed_config
from boxmunge.git_slot import head_sha, tracked_files
from boxmunge.release import live_code_entries

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def held_writes(paths: BoxPaths, project_name: str, manifest: dict[str, Any]
                ) -> list[HeldWrite]:
    """What a live container of the project or its staging could change
    that the installed release (`manifest`) has the host run or read before
    its own containers start. Raises DockerError, ComposeResolveError,
    OSError or ValueError (GitRefError, ReleaseStateError, a pre_deploy
    command shlex cannot split) when that cannot be told."""
    held = [(b.service, b.container, b.source)
            for compose_project in (project_name, f"{project_name}-staging")
            for b in docker_containers.writable_binds_held(compose_project)]
    if not held:
        return []
    project_dir = paths.project_dir(project_name)
    _, read_files = walk_references(project_dir / "compose.yml", (project_dir,))
    model = resolve_deployed_config(project_dir, ["compose.yml"], project_name,
                                    all_profiles=True)
    hook = pre_deploy_command(manifest)
    return held_write_problems(
        held, model, project_dir, [*read_files, *model_env_files(model, project_dir)],
        pre_deploy_files(hook, project_dir), _release_code(project_dir) if hook else [])


def _release_code(project_dir: Path) -> list[str]:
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


def _stop(writes: list[HeldWrite]) -> str:
    return "docker stop " + " ".join(dict.fromkeys(w.container for w in writes))


def deploy_refusal(ref: str, writes: list[HeldWrite]) -> str:
    return (f"{ref} would run or read files on the host that a running container of the "
            f"release it replaces can change; those containers keep running until its "
            f"`compose up`, after its image build and pre_deploy hook:\n{_lines(writes)}\n"
            f"Release it in two steps: first a release that no longer mounts that path "
            f"read-write, then this one. Or stop the container (`{_stop(writes)}`) and "
            f"deploy again.")


def rollback_refusal(project_name: str, writes: list[HeldWrite]) -> str:
    return (f"The rollback of {project_name} would run or read files on the host that a "
            f"running container can change, and it does not stop that container "
            f"itself:\n{_lines(writes)}\nStop it (`{_stop(writes)}`), then run "
            f"'rollback {project_name}' again.")
