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

from boxmunge.fs_tree import remove_nofollow, symlink_nofollow
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.git_slot import GitRefError, clone, head_sha
from boxmunge.git_target import (
    DEFAULT_MANIFEST, STATE_KEY, GitTarget, manifest_as_written_at, parse_manifest_path,
    record_target, require_target_files, show_target_blob,
)
from boxmunge.project_identity import check_project_identity, register_project_identity
from boxmunge.intake import scripts_problems
from boxmunge.log import log_operation
from boxmunge.manifest import ManifestError, validate_manifest
from boxmunge.name_clash import told
from boxmunge.project_registry import add_project, check_new_name, is_registered
from boxmunge.safe_text import without_credentials
from boxmunge.state import StateError, read_state

if TYPE_CHECKING:
    from pathlib import Path

    from boxmunge.paths import BoxPaths


def run_add_git_project(
    name: str, repo_url: str, paths: BoxPaths, ref: str | None = None,
    manifest: str = DEFAULT_MANIFEST,
) -> int:
    """Create a new project from a git repository. Returns 0 on success, 1 when
    it was refused, or was created but not enrolled (add_project)."""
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

    shown_url = without_credentials(repo_url)   # a URL may carry a password: never shown or logged
    # What this run makes, removed again if it stops before the target is
    # recorded (a refusal, an error, an interrupt), so the corrected command
    # runs without "already exists" and no half-made project is left.
    made: list[Path] = [] if os.path.lexists(project_dir) else [project_dir]
    try:
        checked = _clone_and_link(name, repo_url, shown_url, target, ref, paths, made)
    except BaseException:
        if not _was_recorded(paths, name, target):   # stopped right after the record
            _remove_made(made, failed=True)
        raise   # always the original: a failed cleanup only prints what remains
    if checked is None:
        _remove_made(made, failed=False)
        return 1
    written, sha = checked

    try:
        register_project_identity(name, written.get("id", ""), paths)
        enrolled = add_project(name, paths)
    except (ValueError, StateError, OSError) as e:
        # The target is recorded: project-add finishes the registration.
        print(f"ERROR: Project '{name}' was created from {shown_url} but not registered: "
              f"{e}\n  Fix that, then run: project-add {name}", file=sys.stderr)
        return 1

    shown_target = "" if target.is_default else f" (manifest {target.manifest})"
    log_operation("add-git-project", f"Added git project from {shown_url}{shown_target}",
                  paths, project=name)
    print(f"Project '{name}' created from {shown_url}{shown_target}.")
    if not target.is_default:
        _warn_nested_compose(name, project_dir, sha, target, written, paths)
    _print_env_notes(name, project_dir / "repo", target)
    print(f"  Run 'prod-deploy {name}' to deploy its first release; stage the releases "
          f"after it.")
    return 0 if enrolled else 1


def _clone_and_link(name: str, repo_url: str, shown_url: str, target: GitTarget,
                    ref: str | None, paths: BoxPaths,
                    made: list[Path]) -> tuple[dict[str, Any], str] | None:
    """Clone, check the target's manifest in the cloned commit, link the
    project dir to the target's files and record the target. Appends what
    it makes to `made`. None, having printed why, on a refusal."""
    project_dir = paths.project_dir(name)
    repo_dir = project_dir / "repo"
    print(f"Cloning {shown_url}...")
    # Each entry is tracked before it is made, so nothing made goes
    # untracked; one that exists already is never tracked (clone refuses it).
    if not os.path.lexists(repo_dir):
        made.append(repo_dir)
    try:
        clone(repo_url, repo_dir, ref or None)
    except GitRefError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return None

    checked = _checked_manifest(name, repo_dir, target, ref, paths)
    if checked is None:
        return None

    # The project tree is deploy's whoever adds it (an operator's sudo):
    # clone made repo/ as deploy, and the rest is handed over here.
    for sub in ("backups", "data"):
        if not os.path.lexists(project_dir / sub):
            made.append(project_dir / sub)
            mkdir_p_deploy(project_dir / sub)

    # Symlink compose.yml and manifest.yml from the target's directory in
    # repo to the project root. The links stay root's: owning a link grants
    # nothing, and deploy owns the directory holding them.
    for link, src in (("compose.yml", repo_dir / target.repo_rel("compose.yml")),
                      ("manifest.yml", repo_dir / target.manifest)):
        dst = project_dir / link
        if (link == "manifest.yml" or src.exists()) and not os.path.lexists(dst):
            made.append(dst)
            symlink_nofollow(src, dst)

    # Recorded once the project directory exists: a deploy record without
    # one reads as a half-finished removal (project_registry). Nothing made
    # is removed after this: the project is complete but for registration
    # (and an interrupt before the clear is caught by _was_recorded).
    record_target(paths, name, target)
    made.clear()
    return checked


def _was_recorded(paths: BoxPaths, name: str, target: GitTarget) -> bool:
    """Whether this run's nested target is in the deploy record (the default
    is recorded as nothing): the project directory then stays with it."""
    if target.is_default:
        return False
    try:
        return read_state(paths.project_deploy_state(name)).get(STATE_KEY) == target.manifest
    except StateError:
        return False


def _remove_made(made: list[Path], *, failed: bool) -> None:
    """Remove what this run made (newest first), never following a link.
    A removal that fails is reported with what remains, never raised: the
    caller's own error or interrupt is the one that counts."""
    if not made:
        return
    try:
        for path in reversed(made):
            remove_nofollow(path)
    except OSError as e:
        left = ", ".join(str(p) for p in made if os.path.lexists(p))
        print(f"  ERROR: could not remove what this run made ({e}); remove by hand: {left}",
              file=sys.stderr)
        return
    if failed:
        print(f"  Stopped: removed what this run made ({made[0]}).", file=sys.stderr)
    elif len(made) > 1 or made[0].name == "repo":
        print(f"  Removed the clone ({made[0]}); correct the command and run it again.",
              file=sys.stderr)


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
        print(f"  WARN: {told(e)}. prod-deploy refuses the project until it is fixed.")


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
    # Only an absent --manifest is the default: an empty one (an unset
    # variable in a script) is refused by parse_manifest_path.
    manifest = parsed.get("--manifest")
    sys.exit(run_add_git_project(name, repo_url, paths, ref=parsed.get("--ref"),
                                 manifest=DEFAULT_MANIFEST if manifest is None else manifest))
