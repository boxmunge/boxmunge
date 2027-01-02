# SPDX-License-Identifier: Apache-2.0
"""boxmunge-server project-forget <project> — drop a registry entry whose
project directory is gone.

A project-delete that did not finish, or a directory removed by hand, leaves
the name in the registry with nothing behind it. This removes the entry and
the project's leftover state files, never its lock files. It refuses while the project directory
exists (project-delete is the way to remove a project) or while containers
of the project do. Operator-only: run it as root, as boxmunge-server.
"""
import sys

from boxmunge.plugin_consent_snapshot import remove as end_project_access
from boxmunge import docker_containers
from boxmunge.commands.project_delete_cmd import remove_project_state
from boxmunge.docker import DockerError
from boxmunge.fs_walk import running_as_root
from boxmunge.fileutil import LockError, project_lock
from boxmunge.lifecycle import migration_refusal
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import is_registered, remove_project


def _refusal(project: str, paths: BoxPaths) -> str | None:
    """Why the entry must stay, or None. Asked again under the project lock:
    a deploy that created the directory since the first look must win."""
    if not is_registered(project, paths):
        return f"project '{project}' is not registered."
    if paths.project_dir(project).exists():
        return (f"{paths.project_dir(project)} exists, so '{project}' is not forgotten. "
                f"To remove the project, run: project-delete {project}")
    containers = [c.name for p in (project, f"{project}-staging")
                  for c in docker_containers.project_containers(p)]
    if containers:
        return (f"containers of '{project}' still exist ({', '.join(containers)}). "
                f"Remove them with: project-delete {project}")
    return None


def run_project_forget(project: str, paths: BoxPaths) -> int:
    if not running_as_root():
        print(f"ERROR: project-forget is operator-only: run it as root, e.g. "
              f"`sudo boxmunge-server project-forget {project}`.", file=sys.stderr)
        return 1
    refusal = migration_refusal(f"Forgetting '{project}'", paths)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return 1
    try:
        with project_lock(project, paths):
            why = _refusal(project, paths)
            if why:
                print(f"ERROR: {why}", file=sys.stderr)
                return 1
            volumes = docker_containers.project_volumes(project)
            remove_project_state(paths, project)
            remove_project(project, paths)
            ended = _end_access(paths, project)
    except (LockError, DockerError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except ValueError as e:  # the entry was removed between the check and the removal
        print(f"ERROR: {e} Its state files were removed; nothing else to do.",
              file=sys.stderr)
        return 1
    # The project and secrets lock files stay, as project-delete leaves them:
    # another command may have one open, or take it the moment this one lets
    # go, and a name unlinked then gives the next opener a second lock on a
    # fresh inode. A lock file's identity outlives the project it guards.
    log_operation("project-forget", "Registry entry dropped (no project directory)",
                  paths, project=project)
    print(f"Project '{project}' forgotten: removed from the registry, with its "
          f"leftover state files.")
    if volumes:
        print(f"Docker volumes are kept: {', '.join(volumes)}. Remove them with "
              f"`docker volume rm` once you are sure their data is not wanted.")
    return 0 if ended else 1


def cmd_project_forget(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name
    parsed = parse_args("project-forget", args, min_positional=1, max_positional=1)
    project = require_project_name("project-forget", parsed.positional[0], paths=BoxPaths())
    sys.exit(run_project_forget(project, BoxPaths()))


def _end_access(paths, project) -> bool:
    try:
        end_project_access(paths, project)
        return True
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}\n  Access to '{project}' has not ended: its plugin grants and project keys are "
              f"still in force; run "
              f"`sudo {paths.bin / 'boxmunge-consent-snapshot'} remove {project}`", file=sys.stderr)
        return False
