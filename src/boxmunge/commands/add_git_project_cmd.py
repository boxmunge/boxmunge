"""boxmunge add-git-project — create a project from a git repo.

It registers the project (project_registry) as its last step, as
project-add does, so prod-deploy and stage take it: a project refused on
the way is never registered, and a registration that fails says so and
names project-add as the way to finish.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from boxmunge.fs_tree import symlink_nofollow
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.git_slot import GitRefError, clone
from boxmunge.git_target import GitTarget
from boxmunge.identity import check_project_identity, register_project_identity
from boxmunge.intake import scripts_problems
from boxmunge.log import log_operation
from boxmunge.manifest import load_manifest_as_written, validate_manifest, ManifestError
from boxmunge.project_registry import add_project, check_new_name, is_registered
from boxmunge.safe_text import without_credentials
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def run_add_git_project(
    name: str, repo_url: str, paths: BoxPaths, ref: str | None = None,
) -> int:
    """Create a new project from a git repository. Returns 0 on success."""
    project_dir = paths.project_dir(name)

    if project_dir.exists() and (project_dir / "manifest.yml").exists():
        unregistered = ("" if is_registered(name, paths)
                        else f" but is not registered; run: project-add {name}")
        print(f"ERROR: Project '{name}' already exists{unregistered}.", file=sys.stderr)
        return 1
    try:
        check_new_name(name, paths)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    repo_dir = project_dir / "repo"
    shown_url = without_credentials(repo_url)   # a URL may carry a password: never shown or logged
    print(f"Cloning {shown_url}...")
    try:
        clone(repo_url, repo_dir, ref or None)
    except GitRefError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    manifest_path = repo_dir / "manifest.yml"
    if not manifest_path.exists():
        print(f"ERROR: Repository has no manifest.yml at root.", file=sys.stderr)
        return 1

    try:
        manifest = load_manifest_as_written(manifest_path)
    except ManifestError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    errors, warnings = validate_manifest(manifest, name)
    if errors:
        print(f"ERROR: Manifest validation failed:", file=sys.stderr)
        for e in errors:
            print(f"  {e}")
        return 1
    for w in warnings:
        print(f"  WARN: {w}")
    for problem in scripts_problems(project_dir, manifest, GitTarget()):
        print(f"  WARN: {problem}. prod-deploy refuses the project until it is fixed.")

    manifest_id = manifest.get("id", "")
    try:
        check_project_identity(name, manifest_id, paths)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    # The project tree is deploy's whoever adds it (an operator's sudo):
    # clone made repo/ as deploy, and the rest is handed over here.
    mkdir_p_deploy(project_dir / "backups")
    mkdir_p_deploy(project_dir / "data")

    # Symlink compose.yml and manifest.yml from repo to project root. The
    # links stay root's: owning a link grants nothing, and deploy owns the
    # directory holding them.
    compose_src = repo_dir / "compose.yml"
    compose_dst = project_dir / "compose.yml"
    if compose_src.exists() and not compose_dst.exists():
        symlink_nofollow(compose_src, compose_dst)

    manifest_dst = project_dir / "manifest.yml"
    if not manifest_dst.exists():
        symlink_nofollow(manifest_path, manifest_dst)

    register_project_identity(name, manifest_id, paths)
    try:
        add_project(name, paths)
    except (ValueError, StateError, OSError) as e:
        print(f"ERROR: Project '{name}' was created from {shown_url} but not registered: "
              f"{e}\n  Fix that, then run: project-add {name}", file=sys.stderr)
        return 1

    log_operation("add-git-project", f"Added git project from {shown_url}", paths, project=name)
    print(f"Project '{name}' created from {shown_url}.")
    if (repo_dir / "project.env.example").exists():
        print(f"  NOTE: the repository has a project.env.example, which boxmunge does not "
              f"copy: a git project's configuration is set on the box. Set each value "
              f"this box needs with 'secrets set {name} KEY=value' before deploying.")
    print(f"  Run 'prod-deploy {name}' to deploy its first release; stage the releases "
          f"after it.")
    return 0


def cmd_add_git_project(args: list[str]) -> None:
    """CLI entry point for add-git-project command."""
    from boxmunge.commands.argv import parse_args
    from boxmunge.paths import BoxPaths

    parsed = parse_args(
        "add-git-project", args, options={"--ref"},
        min_positional=2, max_positional=2,
    )
    name, repo_url = parsed.positional
    paths = BoxPaths()
    sys.exit(run_add_git_project(name, repo_url, paths, ref=parsed.get("--ref")))
