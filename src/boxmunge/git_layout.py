# SPDX-License-Identifier: Apache-2.0
"""A git project's link layout, and what to tell the operator about it.

`add-git-project` links `<p>/manifest.yml` and `<p>/compose.yml` to the
files of the project's target (git_target) in the checkout at `<p>/repo/`
(`repo/manifest.yml`, or `repo/deploy/uat/manifest.yml` for a manifest
recorded in a subdirectory), so every deploy reads the repository's files.
boxmunge never writes those links (manifest.write_manifest refuses) and
never stashes them. Upgrades by earlier releases replaced the manifest link with a
regular file; such a project keeps deploying a frozen copy until the link
is put back, which only the operator can decide to do.
"""
from __future__ import annotations

import os
import pwd
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from boxmunge.git_target import LINKED_FILES, GitTarget, recorded_target
from boxmunge.manifest import CURRENT_SCHEMA_VERSION, ManifestError, load_manifest_as_written
from boxmunge.paths import BoxPaths
from boxmunge.project_alerts import alert_once, clear_alert
from boxmunge.state import StateError, read_state


def links_into_repo(project_dir: Path, name: str) -> bool:
    """True if `<p>/<name>` is a symlink that resolves inside `<p>/repo/`."""
    path = project_dir / name
    if not path.is_symlink():
        return False
    return path.resolve().is_relative_to((project_dir / "repo").resolve())


def _links_to_target(project_dir: Path, name: str, target: GitTarget) -> bool:
    """True if `<p>/<name>` is a link that suits the target. For the default
    target, any link into repo/ (as always); for a nested one, a link to
    exactly the target's file, however it is spelled (absolute, as
    add-git-project makes it, or relative, as relink_advice does)."""
    path = project_dir / name
    if target.is_default:
        return links_into_repo(project_dir, name)
    return path.is_symlink() and (os.path.realpath(path)
                                  == os.path.realpath(project_dir / target.link_text(name)))


def unlinked_files(project_dir: Path, manifest: dict[str, Any], target: GitTarget) -> list[str]:
    """The LINKED_FILES of a git project that are not links to its target's
    files in repo/ (_links_to_target).

    Only a project with a checkout counts: a bundle may declare
    `source: git` without ever having had one.
    """
    if manifest.get("source") != "git" or not (project_dir / "repo").is_dir():
        return []
    return [n for n in LINKED_FILES if not _links_to_target(project_dir, n, target)]


def missing_files(project_dir: Path, target: GitTarget) -> list[str]:
    """The LINKED_FILES linked to a nested target whose file the checkout
    lacks (the default target's are left to the reads that need them)."""
    if target.is_default:
        return []
    return [n for n in LINKED_FILES if _links_to_target(project_dir, n, target)
            and not os.path.exists(project_dir / n)]


def relink_advice(project_dir: Path, unlinked: list[str], target: GitTarget) -> str:
    """What is wrong and the exact commands that fix it."""
    p = project_dir.name
    q = shlex.quote
    steps = "; ".join(
        f"diff {q(f'{project_dir}/{n}')} {q(f'{project_dir}/{target.link_text(n)}')} && "
        f"ln -sfn {q(target.link_text(n))} {q(f'{project_dir}/{n}')}" for n in unlinked)
    if target.is_default:
        what = (f"{p}: source is git, but {', '.join(unlinked)} "
                f"{'is' if len(unlinked) == 1 else 'are'} not a link into repo/, so "
                f"deploys read a frozen copy instead of the repository")
    else:
        names = (f"{unlinked[0]} is not a link" if len(unlinked) == 1
                 else f"{', '.join(unlinked)} are not links")
        what = (f"{p}: source is git and its manifest is {target.manifest} in the "
                f"repository (recorded at registration), but {names} into "
                f"repo/{target.dir}/, so deploys do not read that directory's files")
    return f"{what}. Confirm the repository's file is the one to use, then re-link: {steps}"


def checkout_advice(project_dir: Path, missing: list[str], target: GitTarget,
                    sha: str) -> str:
    """The target's files are gone from the checkout: the command that puts
    back the commit's. It runs as the deploy user, who owns the checkout
    and runs its git: run as root it would leave root-owned files there."""
    files = ", ".join(target.link_text(n) for n in missing)
    repo = shlex.quote(str(project_dir / "repo"))
    return (f"{project_dir.name}: {files} {'is' if len(missing) == 1 else 'are'} missing "
            f"from the checkout, so deploys cannot read the project's files. Restore "
            f"the checkout as the deploy user (this discards any local edits to the "
            f"repository's tracked files): "
            f"sudo -u deploy git -C {repo} checkout -f --detach {shlex.quote(sha)}")


@dataclass(frozen=True)
class _Problem:
    key: dict[str, Any]   # project_alerts key: what makes it this problem
    title: str
    advice: str


def _deployed(paths: BoxPaths, project: str) -> str:
    """The commit production runs, or HEAD (the checkout's own commit)
    before the project's first deploy records one."""
    return str(read_state(paths.project_deploy_state(project)).get("current_ref") or "HEAD")


def _problem(paths: BoxPaths, project_dir: Path, manifest: dict[str, Any]) -> _Problem | None:
    if manifest.get("source") != "git" or not (project_dir / "repo").is_dir():
        return None
    p = project_dir.name
    try:
        target = recorded_target(paths, p)
        unlinked = unlinked_files(project_dir, manifest, target)
        if unlinked:
            key: dict[str, Any] = {"files": unlinked}
            if not target.is_default:
                key["manifest"] = target.manifest
            return _Problem(key, f"{p}: git project not linked to its repository",
                            relink_advice(project_dir, unlinked, target))
        missing = missing_files(project_dir, target)
        if missing:
            return _Problem({"missing": missing, "manifest": target.manifest},
                            f"{p}: git project's checkout is missing its files",
                            checkout_advice(project_dir, missing, target, _deployed(paths, p)))
    except StateError as e:
        return _Problem({"state": str(e)}, f"{p}: git project's layout cannot be checked",
                        f"{p}: cannot check its git layout: {e}")
    return None


def layout_problem(paths: BoxPaths, project_dir: Path, manifest: dict[str, Any]) -> str | None:
    """What is wrong with a git project's layout and the exact commands that
    fix it (relink_advice, checkout_advice), or None when nothing is."""
    problem = _problem(paths, project_dir, manifest)
    return problem.advice if problem else None


def _unreadable(paths: BoxPaths, project_dir: Path, error: ManifestError) -> str:
    """Why a project's manifest cannot be read. For a project with a nested
    target, a link that dangles beside its checkout: the fix."""
    path = project_dir / "manifest.yml"
    if path.is_symlink() and not path.exists() and (project_dir / "repo").is_dir():
        try:
            nested = not recorded_target(paths, project_dir.name).is_default
        except StateError:
            nested = True   # _problem names the unreadable record
        problem = _problem(paths, project_dir, {"source": "git"}) if nested else None
        if problem is not None:
            return problem.advice
    return f"cannot check its git layout: {error}"


def unlinked_projects(paths: BoxPaths) -> dict[str, str]:
    """Every project with a broken git layout, mapped to layout_problem (or
    to why its manifest could not be read to tell)."""
    found: dict[str, str] = {}
    if not paths.projects.is_dir():
        return found
    for project_dir in sorted(paths.projects.iterdir()):
        manifest_path = project_dir / "manifest.yml"
        if not (manifest_path.exists() or manifest_path.is_symlink()):
            continue
        try:
            manifest = load_manifest_as_written(manifest_path)
        except ManifestError as e:
            found[project_dir.name] = _unreadable(paths, project_dir, e)
            continue
        problem = layout_problem(paths, project_dir, manifest)
        if problem:
            found[project_dir.name] = problem
    return found


def alert_unlinked(paths: BoxPaths, project_dir: Path,
                   manifest: dict[str, Any]) -> str | None:
    """Alert once about a broken layout (clearing the record once it is
    fixed, so a recurrence alerts). Returns layout_problem's advice."""
    p = project_dir.name
    problem = _problem(paths, project_dir, manifest)
    if problem is None:
        clear_alert(paths, p, "git-layout")
        return None
    alert_once(paths, p, "git-layout", problem.key, title=problem.title,
               message=problem.advice, component="upgrade")
    return problem.advice


def schema_advice(project: str, written: object) -> str:
    """What to tell the operator about a repository manifest at an old schema
    (`written` is its schema_version, None when absent)."""
    if written is None:
        return (f"{project}: the repository's manifest.yml has no schema_version "
                f"(read as schema 1). Set schema_version: {CURRENT_SCHEMA_VERSION} "
                f"in the repository and deploy.")
    return (f"{project}: the repository's manifest.yml uses schema {written}; "
            f"boxmunge migrates it in memory to schema {CURRENT_SCHEMA_VERSION}. "
            f"Update it in the repository (set schema_version: "
            f"{CURRENT_SCHEMA_VERSION}) and deploy.")


def alert_old_schema(paths: BoxPaths, project: str, written: object) -> None:
    """Alert once per (repository schema, current schema) pair."""
    alert_once(paths, project, "manifest-schema",
               {"repository_schema": written, "current_schema": CURRENT_SCHEMA_VERSION},
               title=f"{project}: update manifest.yml in the repository",
               message=schema_advice(project, written), component="upgrade")


def repo_ownership_advice(project_dir: Path) -> str | None:
    """git runs as the deploy user, also under sudo (git_slot): name a git
    project whose repo/ (or a file at the top of its .git, such as a
    FETCH_HEAD an earlier root-run fetch left) deploy does not own, with
    the fix. None for a bundle project, or a box with no deploy user (git
    then runs as its caller, and git_slot refuses root-run git)."""
    repo = project_dir / "repo"
    if not repo.is_dir() or repo.is_symlink():
        return None
    try:
        deploy = pwd.getpwnam("deploy").pw_uid
    except KeyError:
        return None
    dot_git = repo / ".git"
    try:
        tops = sorted(dot_git.iterdir()) if dot_git.is_dir() and not dot_git.is_symlink() else []
        foreign = [p for p in [repo, dot_git, *tops]
                   if os.path.lexists(p) and os.lstat(p).st_uid != deploy]
    except OSError as e:
        return (f"{project_dir.name}: cannot check who owns {repo} ({e}); git runs as the "
                f"deploy user, so it must be deploy's: chown -R deploy:deploy {repo}")
    if not foreign:
        return None
    more = f" and {len(foreign) - 1} more" if len(foreign) > 1 else ""
    return (f"{project_dir.name}: {foreign[0]}{more} is not owned by the deploy user, who "
            f"now runs this project's git (also under sudo); its git deploys, stages and "
            f"rollbacks fail until you run: chown -R deploy:deploy {repo}")
