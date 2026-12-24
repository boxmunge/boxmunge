# SPDX-License-Identifier: Apache-2.0
"""Release intake: unpack and validate a candidate tree before it goes live.

Every bundle is extracted into ``<project>/.releases/incoming/`` and checked
there (manifest, identity, user compose hardening). Only a candidate that
passes every check is installed over the live project tree, so a rejected
bundle never reaches the files that root timers later ``compose up``
(audit C-01 / A-02).
"""
from __future__ import annotations

import os
import shlex
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.fs_tree import mkdir_nofollow, rmdir_nofollow, rmtree_nofollow
from boxmunge import proxy_names
from boxmunge.bundle import check_bundle_contents, extract_bundle
from boxmunge.compose_own_files import pre_deploy_command
from boxmunge.compose_validate import (
    ComposeSecurityError, StandingRefusal, validate_user_compose,
)
from boxmunge.project_identity import check_project_identity
from boxmunge.log import log_error, log_warning
from boxmunge.manifest import (
    ManifestError, at_current_schema, load_manifest_as_written, validate_manifest,
)
from boxmunge.name_clash import ToldError, log_told, reworded, told
from boxmunge.commit_scripts import SCRIPTS, links_refusal, script_links, target_dir_problem
from boxmunge.git_target import LINKED_FILES, links_to_target, recorded_target
from boxmunge.state import StateError
from boxmunge.security_overlay import services_with_off_profile
from boxmunge.user_entries import USER_ENTRIES

if TYPE_CHECKING:
    from boxmunge.git_target import GitTarget
    from boxmunge.paths import BoxPaths

# Exit code reserved for compose hardening rejections (audit H-N2).
EXIT_COMPOSE_REJECTED = 3


class IntakeError(ToldError):
    """A candidate release was refused. Carries the command's exit code;
    `standing`: a rule the release breaks as written (StandingRefusal), not
    a change to its files."""

    def __init__(self, message: str, exit_code: int = 1, *, standing: bool = False) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.standing = standing


@contextmanager
def incoming_workspace(paths: BoxPaths, project_name: str) -> Iterator[Path]:
    """Yield an empty ``.releases/incoming/`` dir, removed again on exit.

    Directories this creates (the project dir of a first deploy, the
    ``.releases`` dir) are removed too if they end up empty, so a refused
    first deploy leaves nothing behind. The caller holds the project lock,
    so a leftover ``incoming/`` can only be debris from a crashed run.
    """
    project_dir = paths.project_dir(project_name)
    releases = paths.project_releases(project_name)
    created_project = not project_dir.exists()
    created_releases = not releases.exists()
    incoming = releases / "incoming"
    rmtree_nofollow(incoming, missing_ok=True)
    mkdir_p_deploy(incoming.parent)
    mkdir_nofollow(incoming)
    try:
        yield incoming
    finally:
        rmtree_nofollow(incoming)
        if created_releases and not any(releases.iterdir()):
            rmdir_nofollow(releases)
        if created_project and not any(project_dir.iterdir()):
            rmdir_nofollow(project_dir)


def extract_candidate(bundle_path: Path, workspace: Path) -> Path:
    """Extract a bundle into the workspace and apply the content policy.

    Returns the project tree. A bundle carrying box-owned state
    (secrets.env, security/, data/, backups/) is refused here.
    """
    try:
        tree = extract_bundle(bundle_path, workspace)
        notes = check_bundle_contents(tree)
    except ValueError as e:
        raise IntakeError(str(e)) from e
    for note in notes:
        print(f"  {note}")
    return tree


def cooldown_floor_check(paths: BoxPaths, manifest: dict[str, Any]) -> None:
    """Refuse (IntakeError) a manifest whose security.cooldown_hours is
    below the host's: a project may only lengthen the cooldown. The host
    config is read only when the manifest sets one."""
    if (manifest.get("security") or {}).get("cooldown_hours") is None:
        return
    from boxmunge.config import ConfigError, load_config
    from boxmunge.supply_chain.settings import cooldown_floor_refusal
    try:
        config = load_config(paths, reads=("security.cooldown_hours",))
    except ConfigError as e:
        raise IntakeError(f"cannot check security.cooldown_hours against the host's: {e}") from e
    refusal = cooldown_floor_refusal(manifest, config, paths.config_file)
    if refusal:
        raise IntakeError(refusal)


def validate_release_tree(
    tree: Path, project_name: str, paths: BoxPaths, component: str,
    *, lenient_values: bool = False, tolerated: list[str] | None = None,
    runs_pre_deploy: bool = False, staging: bool = False,
) -> dict[str, Any]:
    """Run every pre-install check on a release tree; return its manifest.
    `staging`: the tree is (or is to be) the project's staged release.

    `lenient_values` (see validate_manifest) is for re-checking a release that
    is already installed, as a start of its containers or a rollback does.
    What it tolerates then, refused only since 0.12, is appended to
    `tolerated` (compose_validate.validate_user_compose), unless the caller
    runs the pre_deploy hook next (`runs_pre_deploy`) and it is what the
    hook runs.

    Raises IntakeError (exit 1, or 3 for a compose hardening rejection).
    Warnings are printed; nothing on disk is changed.
    """
    target = _target(paths, project_name)
    links = target_links_problem(tree, target, project_name)
    if links:
        raise IntakeError(links)
    manifest_path = tree / "manifest.yml"
    if not manifest_path.exists():
        raise IntakeError("Release is missing manifest.yml")
    if not (tree / "compose.yml").exists():
        raise IntakeError("Release is missing compose.yml")
    # Validated as written, so the schema gates (a block that needs a newer
    # schema_version) apply to the author's file; used at the current schema.
    try:
        written = load_manifest_as_written(manifest_path)
    except ManifestError as e:
        raise IntakeError(str(e)) from e

    errors, warnings = validate_manifest(
        written, project_name, lenient_values=lenient_values, tolerated=tolerated)
    if errors:
        detail = "\n".join(f"  {err}" for err in errors)
        raise IntakeError(f"Manifest validation failed:\n{detail}")
    for w in warnings:
        print(f"  WARN: {w}")
    # A start or rollback of an installed release is not refused for it: the
    # host's cooldown applies, and the views warn (supply_chain.settings).
    if not lenient_values:
        cooldown_floor_check(paths, written)
    try:
        manifest = at_current_schema(written, manifest_path)
    except ManifestError as e:
        raise IntakeError(str(e)) from e

    # Names remain exact admission boundaries for an installed release too:
    # leniency tolerates old values, never another stack's names.
    from boxmunge.platform_names import require_project_names
    try:
        require_project_names(paths, project_name, manifest)
    except (ValueError, StateError) as e:
        raise IntakeError(str(e)) from e

    try:
        check_project_identity(project_name, manifest.get("id", ""), paths)
    except ValueError as e:
        raise IntakeError(str(e)) from e

    # A start of an installed release (lenient) is not refused for a script
    # it was deployed without: its smoke check says so instead.
    if not lenient_values:
        problems = scripts_problems(tree, manifest, target)
        if problems:
            raise IntakeError("\n".join(problems))
    try:
        check_release_compose(tree, project_name, paths, manifest,
                              lenient_values=lenient_values, tolerated=tolerated,
                              runs_pre_deploy=runs_pre_deploy, staging=staging)
    except ComposeSecurityError as e:
        problem = e.problem
        log_told(log_error, component,
                 [reworded(lambda word: f"Compose validation rejected: {word(problem)}")],
                 paths, project_name)
        raise IntakeError(problem, exit_code=EXIT_COMPOSE_REJECTED,
                          standing=isinstance(e, StandingRefusal)) from e
    return manifest


def _target(paths: BoxPaths, project_name: str) -> GitTarget:
    try:
        return recorded_target(paths, project_name)
    except StateError as e:
        raise IntakeError(str(e)) from e


def target_links_problem(tree: Path, target: GitTarget, project_name: str) -> str | None:
    """Why a git release's manifest.yml and compose.yml (`tree` is the
    project directory or a staged release) are not links to the files of a
    nested target (git_target.links_to_target), or None. The default
    target keeps any link into repo/, and a regular file, as always."""
    if target.is_default or not (tree / "repo").is_dir():
        return None
    wrong = [n for n in LINKED_FILES if not links_to_target(tree, n, target)]
    if not wrong:
        return None
    one = len(wrong) == 1
    return (f"{' and '.join(f'{tree}/{n}' for n in wrong)} {'is' if one else 'are'} not "
            f"{'a link' if one else 'links'} to the file of the same name in "
            f"repo/{target.dir}/, the directory of {project_name}'s manifest recorded at "
            f"registration ({target.manifest}); nothing is read through "
            f"{'it' if one else 'them'}. For production, `check {project_name}` gives the "
            f"commands that re-link it; a staged release is made again by "
            f"`stage {project_name}`")


def _backup_service(manifest: dict[str, Any]) -> str | None:
    """backup.service when a backup is configured with one (validate_manifest
    has checked its type)."""
    backup = manifest.get("backup")
    if not isinstance(backup, dict) or backup.get("type", "none") == "none":
        return None
    service = backup.get("service")
    return service if isinstance(service, str) and service else None


def check_release_compose(tree: Path, project_name: str, paths: BoxPaths,
                          manifest: dict[str, Any], *, lenient_values: bool = False,
                          tolerated: list[str] | None = None,
                          runs_pre_deploy: bool = False, staging: bool = False) -> None:
    """The release's compose.yml against the hardening, isolation and
    posture rules (compose_validate.validate_user_compose), with the
    manifest (at the current schema) it would deploy with. Deploy and
    `validate` both run it. Raises ComposeSecurityError.

    Then the names its routed services would hold on boxmunge-proxy, as
    production (or, `staging`, as the staged copy), against every other
    compose project on the box (proxy_names): a name it would take is
    refused, or with `lenient_values` (an installed release) printed and
    added to `tolerated`; what it shares or owns is warned about.

    User compose is checked against silent-floor-defeating keys before any
    overlay exists: compose's multi-file merge would otherwise let a user
    `privileged: true` win over the boxmunge baseline."""
    validate_user_compose(
        tree / "compose.yml", paths,
        off_services={svc for svc, _ in services_with_off_profile(manifest)},
        project_name=project_name,
        cve_policy=manifest.get("security"),
        manifest_services=manifest.get("services"),
        user_entries=manifest.get(USER_ENTRIES),
        lenient_values=lenient_values,
        pre_deploy=pre_deploy_command(manifest),
        tolerated=tolerated,
        runs_pre_deploy=runs_pre_deploy,
        backup_service=_backup_service(manifest),
    )
    names = proxy_names.box_name_check(paths, project_name, manifest, staging=staging)
    if names.refused and not lenient_values:
        raise ComposeSecurityError(names.refused[0])
    for clash in dict.fromkeys(map(told, names.refused)):
        print(f"  WARN: {clash} (refused from 0.12 at the next deploy)")
    if tolerated is not None:
        tolerated += names.refused
    if not lenient_values:  # a start does not repeat them
        for warning in dict.fromkeys(map(told, names.warnings)):
            print(f"  WARN: {warning}")
        log_told(log_warning, "compose-validate", names.warnings, paths, project_name)


def scripts_problems(tree: Path, manifest: dict[str, Any], target: GitTarget) -> list[str]:
    """Each script the manifest runs that the release does not have as a
    regular file (a link is not one: it dangles in the container).

    A smoke check runs ``/boxmunge-scripts/<its file name>`` in the
    container, which mounts the release's ``boxmunge-scripts/``, and a
    relative pre_deploy command is run from the release's top directory.
    A git project's ``boxmunge-scripts/`` is its commit's when the commit
    has one (in ``repo/``, in the directory of the project's ``target``
    manifest: git_target; commit_scripts.install_commit_scripts copies it
    beside), else the project directory's own. Refused before compose runs:
    Docker would otherwise create a missing ``boxmunge-scripts/`` as an
    empty root-owned directory."""
    git = (tree / "repo").is_dir()
    if git:
        problem = target_dir_problem(tree, target)
        if problem:
            return [f"{problem}: boxmunge reads a git project's "
                    f"{target.repo_rel(SCRIPTS)}/ without following links; check its "
                    f"commit out again (deploy or stage it again)"]
    repo_scripts = tree / "repo" / target.repo_rel(SCRIPTS)
    from_repo = git and os.path.lexists(repo_scripts)
    if from_repo:
        links = script_links(repo_scripts)
        if links:
            return [links_refusal(links, "the repository")]
    commit = target if git else None
    problems = []
    services = manifest.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        smoke = svc.get("smoke") if isinstance(svc, dict) else None
        if isinstance(smoke, str) and smoke:
            rel = f"{SCRIPTS}/{PurePosixPath(smoke).name}"
            problem = _script_problem(tree, rel, commit, from_repo, within=SCRIPTS)
            if problem:
                problems.append(f"service {name}: smoke {smoke!r} runs /{rel} in its "
                                f"container, but {problem}")
    program = _pre_deploy_program(manifest.get("deploy"))
    if "/" in program and not program.startswith("/"):
        rel = os.path.normpath(program)
        problem = _script_problem(tree, rel, commit, from_repo, within=".")
        if problem:
            problems.append(f"deploy.pre_deploy runs {program!r} from the project "
                            f"directory, but {problem}")
    return problems


def _pre_deploy_program(deploy: object) -> str:
    hook = deploy.get("pre_deploy") if isinstance(deploy, dict) else None
    try:
        words = shlex.split(hook) if isinstance(hook, str) else []
    except ValueError:
        return ""  # validate_manifest names the quoting problem
    return words[0] if words else ""


def _script_problem(tree: Path, rel: str, commit: GitTarget | None, from_repo: bool, *,
                    within: str) -> str | None:
    """Why ``rel`` cannot run, or None. A regular file runs. So does a link
    (a bundle may ship one) whose target is a regular file inside
    ``tree/within``: the container sees only boxmunge-scripts/, and
    pre_deploy runs in the project. A git commit's own scripts hold no
    link at all (script_links, checked first). ``commit``: a git release's
    target, None for a bundle."""
    in_repo = commit is not None and from_repo and rel.split("/")[0] == SCRIPTS
    path = tree / "repo" / commit.repo_rel(rel) if in_repo else tree / rel
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _missing(rel, commit, from_repo)
    except OSError as e:
        return f"{rel} cannot be read ({e})"
    if stat.S_ISREG(st.st_mode):
        return None
    bound = os.path.realpath(tree / within)
    real = os.path.realpath(path)
    if stat.S_ISLNK(st.st_mode) and not in_repo and real.startswith(bound + os.sep) \
            and os.path.isfile(real):
        return None
    if stat.S_ISLNK(st.st_mode):
        inside = SCRIPTS + "/" if within == SCRIPTS else "the project"
        return (f"{rel} is a link that does not resolve to a regular file inside "
                f"{inside} (it resolves to {real}), so it would not run: make it a regular "
                f"file, or a relative link to one inside {inside}")
    return f"{rel} is not a regular file: replace it with the script itself"


def _missing(rel: str, commit: GitTarget | None, from_repo: bool) -> str:
    if commit is None:
        return (f"the release has no {rel}: add it to the project, then upload a new "
                f"bundle and deploy it")
    scripts = commit.repo_rel(SCRIPTS)
    if rel.split("/")[0] == SCRIPTS:
        where = ("the repository has" if from_repo else
                 f"the commit has no {scripts}/, and the project directory has")
        shown = commit.repo_rel(rel) if from_repo else rel
        return (f"{where} no {shown} as a regular file: commit it in the repository, then "
                f"deploy that commit")
    placed = f" (as {SCRIPTS}/)" if commit.dir else ""
    return (f"the project directory has no {rel}: of a git project's repository, only "
            f"{scripts}/ is put there{placed}, so commit the script under {scripts}/ and "
            f"name it as {SCRIPTS}/<script>")


def check_installable(tree: Path, project_dir: Path) -> None:
    """Refuse, before anything changes, a release install_release would refuse."""
    from boxmunge.release import check_install
    try:
        check_install(tree, project_dir)
    except ValueError as e:
        raise IntakeError(str(e)) from e


def report_refusal(e: IntakeError) -> int:
    """Print an intake refusal to stderr and return its exit code."""
    print(f"ERROR: {told(e)}", file=sys.stderr)
    return e.exit_code
