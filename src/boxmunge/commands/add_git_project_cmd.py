"""boxmunge add-git-project — create a project from a git repo.

It registers the project (project_registry) as its last step, as
project-add does, so prod-deploy and stage take it: a project refused on
the way is never registered, and a registration that fails says so and
names project-add as the way to finish.

`--manifest` names the project's manifest inside the repository
(git_target): `manifest.yml` at the top by default, or one in a
subdirectory, whose directory then holds the project's compose.yml and
boxmunge-scripts/. The manifest is read from the cloned commit, never the
work tree. A refusal after the clone removes the clone, so the corrected
command can run again.
"""
from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING, Any

from boxmunge.fs_tree import rmtree_nofollow, symlink_nofollow
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.git_slot import GitRefError, clone, head_sha
from boxmunge.git_target import (
    DEFAULT_MANIFEST, GitTarget, manifest_as_written_at, parse_manifest_path, record_target,
    require_target_files, show_target_blob,
)
from boxmunge.identity import check_project_identity, register_project_identity
from boxmunge.intake import scripts_problems
from boxmunge.log import log_operation
from boxmunge.manifest import ManifestError, validate_manifest
from boxmunge.project_registry import add_project, check_new_name, is_registered
from boxmunge.safe_text import without_credentials
from boxmunge.state import StateError

if TYPE_CHECKING:
    from pathlib import Path

    from boxmunge.paths import BoxPaths


def run_add_git_project(
    name: str, repo_url: str, paths: BoxPaths, ref: str | None = None,
    manifest: str = DEFAULT_MANIFEST,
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
        target = parse_manifest_path(manifest)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    repo_dir = project_dir / "repo"
    made_dir = not os.path.lexists(project_dir)
    shown_url = without_credentials(repo_url)   # a URL may carry a password: never shown or logged
    print(f"Cloning {shown_url}...")
    try:
        clone(repo_url, repo_dir, ref or None)
    except GitRefError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1

    checked = _checked_manifest(name, repo_dir, target, ref, paths)
    if checked is None:
        # Nothing but the clone exists yet: remove it, so the corrected
        # command runs without "already exists".
        rmtree_nofollow(project_dir if made_dir else repo_dir)
        print(f"  Removed the clone ({project_dir if made_dir else repo_dir}); "
              f"correct the command and run it again.", file=sys.stderr)
        return 1
    written, sha = checked
    manifest_id = written.get("id", "")

    # The project tree is deploy's whoever adds it (an operator's sudo):
    # clone made repo/ as deploy, and the rest is handed over here.
    mkdir_p_deploy(project_dir / "backups")
    mkdir_p_deploy(project_dir / "data")

    # Symlink compose.yml and manifest.yml from the target's directory in
    # repo to the project root. The links stay root's: owning a link grants
    # nothing, and deploy owns the directory holding them.
    compose_src = repo_dir / target.repo_rel("compose.yml")
    compose_dst = project_dir / "compose.yml"
    if compose_src.exists() and not compose_dst.exists():
        symlink_nofollow(compose_src, compose_dst)

    manifest_dst = project_dir / "manifest.yml"
    if not manifest_dst.exists():
        symlink_nofollow(repo_dir / target.manifest, manifest_dst)

    # Recorded once the project directory exists: a deploy record without
    # one reads as a half-finished removal (project_registry).
    record_target(paths, name, target)
    register_project_identity(name, manifest_id, paths)
    if not target.is_default:
        _warn_nested_compose(name, project_dir, sha, target, written, paths)
    try:
        add_project(name, paths)
    except (ValueError, StateError, OSError) as e:
        print(f"ERROR: Project '{name}' was created from {shown_url} but not registered: "
              f"{e}\n  Fix that, then run: project-add {name}", file=sys.stderr)
        return 1

    shown_target = "" if target.is_default else f" (manifest {target.manifest})"
    log_operation("add-git-project", f"Added git project from {shown_url}{shown_target}",
                  paths, project=name)
    print(f"Project '{name}' created from {shown_url}{shown_target}.")
    _print_env_notes(name, repo_dir, target)
    print(f"  Run 'prod-deploy {name}' to deploy its first release; stage the releases "
          f"after it.")
    return 0


def _checked_manifest(name: str, repo_dir: Path, target: GitTarget, ref: str | None,
                      paths: BoxPaths) -> tuple[dict[str, Any], str] | None:
    """The target's manifest as written in the cloned commit, and the
    commit, once it passes the checks a deploy makes (files, name, schema,
    scripts, identity); None, having printed why, when it does not."""
    try:
        sha = head_sha(repo_dir)
        require_target_files(repo_dir, sha, target, ref)
        written = manifest_as_written_at(repo_dir, sha, target)
    except (GitRefError, ManifestError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return None

    project = written.get("project")
    if not target.is_default and project and project != name:
        print(f"ERROR: {target.manifest} at {sha} is project {project!r}, not {name!r}: "
              f"give {name}'s manifest with --manifest (each target's manifest names its "
              f"own project).", file=sys.stderr)
        return None
    errors, warnings = validate_manifest(written, name)
    if errors:
        print(f"ERROR: Manifest validation failed:", file=sys.stderr)
        for e in errors:
            print(f"  {e}")
        return None
    for w in warnings:
        print(f"  WARN: {w}")
    for problem in scripts_problems(repo_dir.parent, written, target):
        print(f"  WARN: {problem}. prod-deploy refuses the project until it is fixed.")

    try:
        check_project_identity(name, written.get("id", ""), paths)
    except (ValueError, StateError) as e:
        where = "" if target.is_default else f"{target.manifest} at {sha}: "
        print(f"ERROR: {where}{e}", file=sys.stderr)
        return None
    return written, sha


def _warn_nested_compose(name: str, project_dir: Path, sha: str, target: GitTarget,
                         written: dict[str, Any], paths: BoxPaths) -> None:
    """A nested target's compose.yml, checked now as prod-deploy will check
    it, and its relative paths that look written for its own directory
    (compose_path_hints). Warnings only: the first deploy refuses."""
    import yaml

    from boxmunge.compose_path_hints import relative_path_hints
    from boxmunge.compose_validate import ComposeSecurityError
    from boxmunge.intake import check_release_compose
    from boxmunge.manifest import at_current_schema
    try:
        compose = yaml.safe_load(show_target_blob(project_dir / "repo", sha, target.repo_rel("compose.yml")))
    except (GitRefError, yaml.YAMLError) as e:
        print(f"  WARN: cannot read {target.repo_rel('compose.yml')} at {sha}: {e}")
        return
    for hint in relative_path_hints(project_dir, compose, target):
        print(f"  WARN: {hint}")
    try:
        manifest = at_current_schema(written, project_dir / "manifest.yml")
        check_release_compose(project_dir, name, paths, manifest)
    except (ComposeSecurityError, ManifestError) as e:
        print(f"  WARN: {e}. prod-deploy refuses the project until it is fixed.")


def _print_env_notes(name: str, repo_dir: Path, target: GitTarget) -> None:
    """boxmunge reads no project.env from a repository: say so for the
    files the target's directory has."""
    if (repo_dir / target.repo_rel("project.env")).exists():
        print(f"  NOTE: the repository has {target.repo_rel('project.env')}, which boxmunge "
              f"does not read: a git project's configuration is set on the box. Move its "
              f"values to compose.yml's environment:, or set each with "
              f"'secrets set {name} KEY=value'.")
    if (repo_dir / target.repo_rel("project.env.example")).exists():
        what = ("a project.env.example" if target.is_default
                else target.repo_rel("project.env.example"))
        print(f"  NOTE: the repository has {what}, which boxmunge does not "
              f"copy: a git project's configuration is set on the box. Set each value "
              f"this box needs with 'secrets set {name} KEY=value' before deploying.")


def cmd_add_git_project(args: list[str]) -> None:
    """CLI entry point for add-git-project command."""
    from boxmunge.commands.argv import parse_args
    from boxmunge.paths import BoxPaths

    parsed = parse_args(
        "add-git-project", args, options={"--ref", "--manifest"},
        min_positional=2, max_positional=2,
    )
    name, repo_url = parsed.positional
    paths = BoxPaths()
    sys.exit(run_add_git_project(name, repo_url, paths, ref=parsed.get("--ref"),
                                 manifest=parsed.get("--manifest") or DEFAULT_MANIFEST))
