# SPDX-License-Identifier: Apache-2.0
"""Git for git-sourced projects: fetching, ref resolution, HEAD, detached
checkouts and the staged clone (materialise). A project's files are read
from a commit by git_target.

An operator's ref is resolved once, to a full SHA, from origin's refs after
a fetch: 40 hex characters name that commit; otherwise exactly one of
refs/remotes/origin/<ref> and refs/tags/<ref> must exist. A plain
`git rev-parse <ref>` would pick up a stale local branch, so it is never
used for an operator's ref; refs boxmunge recorded itself (deploy history)
go through resolve_recorded_ref.

Every name is checked in Python before git runs, and every call that takes
one passes --end-of-options, so no ref is ever read as an option, a range
or a path. Run as root, git runs as the deploy user, who owns the
repository; the repository's hooks and fsmonitor never run.
"""
from __future__ import annotations

import os
import pwd
import re
import shlex
import stat
import subprocess
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from collections.abc import Collection
from typing import TYPE_CHECKING

from boxmunge.fs_tree import mkdir_nofollow
from boxmunge.as_deploy import (
    NoDeployUser, OverLimit, deploy_account, read_as_deploy, run_as_deploy,
)
from boxmunge.fs_nofollow import (
    chmod_nofollow, chown_tree_deploy, copy_entry_nofollow, mkdir_p_deploy,
)
from boxmunge.fs_walk import open_dir_path, running_as_root
from boxmunge.safe_text import line, without_credentials

if TYPE_CHECKING:
    from boxmunge.git_target import GitTarget

GIT_TIMEOUT = 300
_FULL_SHA = re.compile(r"[0-9a-f]{40}")
_SHORT_SHA = re.compile(r"[0-9a-f]{4,39}")
# git check-ref-format's rules, plus no leading "-" (an option) or "/".
_BAD_NAME = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//|^[-/.]|/\.|\.lock(/|$)|[/.]$")


class GitRefError(ValueError):
    """A ref that cannot be resolved to exactly one commit, or a git failure."""


def _require_deploy_owned(repo: Path, uid: int) -> None:
    """git as deploy refuses a repository deploy does not own (one cloned with
    sudo), and its advice to add safe.directory is wrong here: say to chown."""
    for path in (repo, repo / ".git"):
        try:
            owner = os.lstat(path).st_uid
        except FileNotFoundError:
            continue  # not a repository: git says so
        except OSError as e:
            raise GitRefError(f"cannot inspect {path}: {e}") from e
        if owner != uid:
            raise GitRefError(f"{repo} must be owned by the deploy user (chown -R "
                              f"deploy:deploy {repo}), then retry; {path} is owned by "
                              f"uid {owner}")


# Set on every git call, over any config file. The ext:: and fd:: transports
# run commands (or read file descriptors) instead of fetching, and git's own
# default refuses them, but /etc/gitconfig or deploy's ~/.gitconfig could
# allow them: an add-git-project URL reaches `git clone` verbatim.
_FORCED_CONFIG = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                  "-c", "protocol.ext.allow=never", "-c", "protocol.fd.allow=never")


_SOURCE_FETCH = ContextVar("plugin_source_git", default=False)


@contextmanager
def source_fetch():
    """Source plugins never fetch a local repository, including via redirects."""
    token = _SOURCE_FETCH.set(True)
    try:
        yield
    finally:
        _SOURCE_FETCH.reset(token)


def _config():
    return (*_FORCED_CONFIG, *(("-c", "protocol.file.allow=never") if _SOURCE_FETCH.get() else ()))


def _git(args: list[str], cwd: Path, *, timeout: int = 60) -> subprocess.CompletedProcess:
    """git's result; a hang, output that is not UTF-8 or no deploy user to
    run it as root raises GitRefError, so callers handle one error type.

    The repository and its config are deploy's, so whatever git runs from
    them (filters) is deploy's code: as root it runs as deploy, without
    deploy's supplementary groups, and like every run it gets the deploy
    shell's environment, no stdin and its own session (as_deploy). It reads
    the config git run by deploy itself reads: deploy's own and the system
    config (/etc/gitconfig). The repository's hooks and fsmonitor never run,
    and the ext:: and fd:: transports are refused (_FORCED_CONFIG)."""
    try:
        if running_as_root():
            _require_deploy_owned(cwd, deploy_account().pw_uid)
        return run_as_deploy(["git", *_config(), *args], cwd,
                             supplementary_groups=False, timeout=timeout, check=False)
    except NoDeployUser as e:
        raise GitRefError(str(e)) from e
    except subprocess.TimeoutExpired as e:
        raise GitRefError(f"git {args[0]} in {cwd} timed out after {timeout}s") from e
    except UnicodeDecodeError as e:
        raise GitRefError(f"git {args[0]} in {cwd} wrote output that is not UTF-8: {e}") from e


def _git_bytes(args: list[str], cwd: Path, *, limit: int,
               timeout: int = 60) -> subprocess.CompletedProcess:
    """_git, with stdout as bytes and never more than `limit` of them held:
    git writing more is stopped and refused (GitRefError)."""
    try:
        if running_as_root():
            _require_deploy_owned(cwd, deploy_account().pw_uid)
        return read_as_deploy(["git", *_config(), *args], cwd,
                              supplementary_groups=False, limit=limit, timeout=timeout)
    except NoDeployUser as e:
        raise GitRefError(str(e)) from e
    except OverLimit as e:
        raise GitRefError(f"git {args[0]} in {cwd} wrote more than {limit} bytes; it was "
                          f"stopped") from e
    except subprocess.TimeoutExpired as e:
        raise GitRefError(f"git {args[0]} in {cwd} timed out after {timeout}s") from e


def _check_name(name: str) -> None:
    if not name or name == "@" or _BAD_NAME.search(name):
        raise GitRefError(f"{name!r} is not a valid git ref name or SHA")


def _commit(repo: Path, name: str) -> str | None:
    _check_name(name)
    result = _git(["rev-parse", "-q", "--verify", "--end-of-options", f"{name}^{{commit}}"], repo)
    if result.returncode == 0:
        return result.stdout.strip()
    # -q --verify exits 1, silently, for a name that names no single commit;
    # any other exit is git failing (not a repository, dubious ownership, corruption).
    if result.returncode == 1 and not result.stderr.strip():
        return None
    raise GitRefError(f"git rev-parse {name} in {repo} failed (exit {result.returncode}): "
                      f"{result.stderr.strip()}")


def rev_parse(repo: Path, name: str) -> str | None:
    """The full SHA of the commit `name` names, or None if it names none.
    Raises GitRefError for a name that is not a valid ref or SHA, or when
    git itself fails."""
    return _commit(repo, name)


def fetch(repo: Path) -> None:
    """Add origin's objects and refs; never changes HEAD or the work tree."""
    result = _git(["fetch", "-q", "--prune", "--tags", "--no-recurse-submodules", "origin"],
                  repo, timeout=GIT_TIMEOUT)
    if result.returncode != 0:
        raise GitRefError(f"git fetch in {repo} failed: {result.stderr.strip()}"
                          f"{_fetch_hint(repo, result.stderr)}")


def clone(url: str, dest: Path, ref: str | None = None) -> None:
    """Clone `url` into `dest`, which must not exist, at `ref` if given.

    Like every git call it runs through _git: as root, as deploy, so the
    repository is deploy's from the start. dest's parent is made
    deploy-owned first; one that exists must already be deploy's."""
    if ref is not None:
        _check_name(ref)
    if os.path.lexists(dest):
        raise GitRefError(f"{dest} already exists; remove it and retry")
    mkdir_p_deploy(dest.parent)
    branch = ["--branch", ref] if ref is not None else []
    result = _git(["clone", "-q", "--no-recurse-submodules", *branch, "--", url, str(dest)],
                  dest.parent, timeout=GIT_TIMEOUT)
    if result.returncode != 0:
        hint = _fetch_hint(dest, result.stderr) if _REMOTE_AUTH.search(result.stderr) else ""
        shown = without_credentials(url)
        raise GitRefError(f"git clone of {shown} failed: "
                          f"{result.stderr.strip().replace(url, shown)}{hint}")


# git's own words for a file it cannot write in the repository, and for a
# remote that refused who asked (ssh, or https credentials).
_LOCAL_PERMISSION = re.compile(r"(cannot open|unable to create|insufficient permission)"
                               r"[^\n]*", re.IGNORECASE)
_REMOTE_AUTH = re.compile(r"Permission denied \(publickey|Host key verification failed|"
                          r"Authentication failed|could not read Username")


def _git_user() -> str:
    """Who runs git: deploy when boxmunge runs as root (_git)."""
    return "deploy" if running_as_root() else pwd.getpwuid(os.getuid()).pw_name


def _fetch_hint(repo: Path, stderr: str) -> str:
    user = _git_user()
    if _REMOTE_AUTH.search(stderr):
        return (f" (origin refused {user}, who runs git: boxmunge fetches as {user}, "
                f"with {user}'s own SSH key, known_hosts and credentials, also when run "
                f"as root. Give that key access to the repository, or add origin's host "
                f"key for {user}, then retry)")
    if _LOCAL_PERMISSION.search(stderr) and "Permission denied" in stderr:
        return (f" (files in {repo}/.git are not writable by {user}, who runs git: "
                f"chown -R {user}:{user} {repo}, then retry)")
    return ""


def resolve_ref(repo: Path, ref: str, *, mirror: bool = False) -> str:
    """An operator's ref (--ref, or the manifest's) as a full SHA, from
    origin's refs as the last fetch left them (module docstring)."""
    if not isinstance(ref, str):
        raise GitRefError(f"ref {ref!r} is not a string: quote it in manifest.yml")
    if _FULL_SHA.fullmatch(ref):
        sha = _commit(repo, ref)
        if sha != ref:
            raise GitRefError(f"commit {ref} is not in the repository (after fetching origin)")
        return sha
    _check_name(ref)
    if ref == "HEAD" or ref.startswith("refs/"):
        raise GitRefError(f"{ref!r} is not a branch or tag name: give a branch or tag of "
                          f"origin, or a full 40-character commit SHA")
    prefix = "refs/heads" if mirror else "refs/remotes/origin"
    branch = _commit(repo, f"{prefix}/{ref}")
    tag = _commit(repo, f"refs/tags/{ref}")
    if branch and tag:
        raise GitRefError(f"{ref!r} is both a branch and a tag of origin; give the full "
                          f"40-character commit SHA instead")
    if branch or tag:
        return branch or tag  # type: ignore[return-value]
    hint = (" (an abbreviated commit SHA is not accepted: give all 40 characters)"
            if _SHORT_SHA.fullmatch(ref) else "")
    raise GitRefError(f"{ref!r} is neither a branch nor a tag of origin{hint}")


def resolve_recorded_ref(repo: Path, ref: str) -> str:
    """A ref boxmunge recorded itself (deploy history): a full SHA, or a
    short one written by 0.10.1 that names exactly one commit. A short ref
    is looked up as an object name only, never as a branch or tag of that
    name, so no ref can redirect it."""
    if not _SHORT_SHA.fullmatch(ref or "") and not _FULL_SHA.fullmatch(ref or ""):
        raise GitRefError(f"recorded ref {ref!r} is not a commit SHA")
    if _FULL_SHA.fullmatch(ref):
        candidates = [ref]
    else:
        result = _git(["rev-parse", f"--disambiguate={ref}"], repo)
        if result.returncode != 0:
            raise GitRefError(f"git rev-parse --disambiguate={ref} in {repo} failed "
                              f"(exit {result.returncode}): {result.stderr.strip()}")
        candidates = result.stdout.split()
    commits = [sha for sha in candidates if _commit(repo, sha) == sha]
    if not commits:
        raise GitRefError(f"recorded commit {ref} is not in the repository, or is ambiguous")
    if len(commits) > 1:
        raise GitRefError(f"recorded commit {ref} is ambiguous: it matches "
                          f"{', '.join(commits)}. Deploy a fix to record a full SHA, or "
                          f"give the full 40-character SHA of the commit you mean")
    return commits[0]


def head_sha(repo: Path) -> str:
    sha = _commit(repo, "HEAD")
    if sha is None:
        raise GitRefError(f"{repo} has no HEAD commit")
    return sha


def commit_subject(repo: Path, sha: str) -> str:
    """The first line of commit `sha`'s message, as safe one-line text."""
    _require_full_sha(sha, "the commit")
    result = _git(["show", "-s", "--format=%s", "--end-of-options", sha], repo)
    if result.returncode != 0:
        raise GitRefError(f"git show {sha} in {repo} failed (exit {result.returncode}): "
                          f"{result.stderr.strip()}")
    return line(result.stdout.strip(), 200)


def tracked_files(repo: Path, sha: str) -> list[str]:
    """Every path `sha` tracks, relative to the repository."""
    _require_full_sha(sha, "list the files of")
    result = _git(["ls-tree", "-r", "-z", "--name-only", "--end-of-options", sha], repo)
    if result.returncode != 0:
        raise GitRefError(f"cannot list the files of {sha}: {result.stderr.strip()}")
    return [name for name in result.stdout.split("\0") if name]


def has_untracked(repo: Path) -> bool:
    """Whether the work tree holds any file the index does not track,
    ignored ones included (an untracked directory is listed once)."""
    result = _git(["ls-files", "-z", "--others", "--directory", "--no-empty-directory"],
                  repo)
    if result.returncode != 0:
        raise GitRefError(f"cannot list the untracked files of {repo}: "
                          f"{result.stderr.strip()}")
    return bool(result.stdout.strip("\0"))


def untracked_files(repo: Path, rels: list[str] | None = None) -> list[str]:
    """Every file in the work tree that the index does not track, ignored
    ones included, relative to the repository: under `rels` (relative to
    it), or anywhere when None."""
    if rels == []:
        return []
    spec = ["--", *(f":(literal){rel}" for rel in rels)] if rels is not None else []
    result = _git(["ls-files", "-z", "--others", *spec], repo)
    if result.returncode != 0:
        raise GitRefError(f"cannot list the untracked files of {repo}: "
                          f"{result.stderr.strip()}")
    return [name for name in result.stdout.split("\0") if name]


def _require_full_sha(sha: str, what: str) -> None:
    if not _FULL_SHA.fullmatch(sha or ""):
        raise GitRefError(f"refusing to {what} {sha!r}: not a full SHA")


def checkout_detached(repo: Path, sha: str) -> None:
    """Check out `sha` with HEAD detached; the repository's hooks never run."""
    _require_full_sha(sha, "check out")
    result = _git(["checkout", "-q", "-f", "--detach", "--no-recurse-submodules",
                   "--end-of-options", sha], repo,
                  timeout=GIT_TIMEOUT)
    if result.returncode != 0:
        raise GitRefError(
            f"git checkout {sha} in {repo} failed: {result.stderr.strip()}. If an earlier "
            f"checkout was interrupted, remove {repo}/.git/index.lock if it is there and "
            f"run 'git -C {repo} checkout -f --detach {sha}' as the deploy user, then retry")


def checkout_release(project_dir: Path, sha: str, target: GitTarget) -> None:
    """Check ``sha`` out in production's ``repo/`` (checkout_detached) and
    install the boxmunge-scripts/ of its ``target`` directory beside it
    (commit_scripts.install_commit_scripts). Idempotent, so a resume at any
    phase makes sure the tree is the SHA's."""
    from boxmunge.data_dirs import ReleaseStateError
    from boxmunge.commit_scripts import install_commit_scripts
    checkout_detached(project_dir / "repo", sha)
    try:
        install_commit_scripts(project_dir, target)
    except (OSError, ReleaseStateError) as e:
        raise GitRefError(f"{sha} is checked out, but installing its boxmunge-scripts/ "
                          f"failed: {e}") from e


def is_full_sha(ref: str) -> bool:
    """A git install's ref: deploys and stages record full commit SHAs."""
    return bool(_FULL_SHA.fullmatch(ref or ""))


SUBMODULE_WARN = ("submodules are not checked out; neither production nor staging "
                  "will have them")


def materialise(project_dir: Path, sha: str, release: Path, *, target: GitTarget,
                made: Collection[str] = ()) -> list[str]:
    """Check ``sha`` out in ``release/repo``, a local clone of production's
    repository, and copy production's other release-code entries beside it
    (spec 'Git-sourced projects', steps 3-4), with the scripts of the
    project's ``target`` directory installed. For a nested ``target``,
    ``release/manifest.yml`` and ``release/compose.yml`` link to its files
    in the clone (copy_project_entries). ``release`` is an empty directory.
    Returns the warnings to print. Production's HEAD, work tree and refs are
    never changed.

    The clone hardlinks production's objects and keeps no alternates, so it
    is independent of production's repository. It gets no hooks
    (--template=) and none of production's config, so nothing in that
    deploy-writable .git (hooks, fsmonitor, filter drivers) runs; a commit
    that would need a filter driver is refused, as are links that leave
    the staged release: staging runs only from the staged tree. ``made``
    is what the current slot records that staging created (staging_copies).
    """
    from boxmunge.commit_scripts import install_commit_scripts
    _require_full_sha(sha, "stage")
    _refuse_foreign_copies(project_dir, made)
    source, clone = project_dir / "repo", release / "repo"
    # As root, git runs as deploy: only the clone's own directory is deploy's
    # while root copies into release/, so deploy cannot plant names there.
    chmod_nofollow(release, 0o755)  # whatever root's umask: deploy must reach repo/
    clone_commit(source, sha, clone)
    copy_project_entries(project_dir, release, target)
    install_commit_scripts(release, target)
    _refuse_escaping_links(release)
    chown_tree_deploy(release)  # the slot is deploy's, as the user's own stage makes it
    return [SUBMODULE_WARN] if os.path.lexists(clone / ".gitmodules") else []


def clone_commit(source: Path, sha: str, clone: Path, *, hardlinks: bool = True,
                 timeout: int = GIT_TIMEOUT) -> None:
    """Independent detached clone of an exact commit, without executable config.

    Shared by existing staging and the Git v2 mirror primitive. v2 disables
    hard links as well as alternates, so even object storage is separate.
    Caller holds the source/project lock and owns the destination lifecycle.
    """
    _require_full_sha(sha, "materialise")
    if os.path.lexists(clone):
        raise GitRefError(f"{clone} already exists; choose a new release destination")
    mkdir_nofollow(clone)
    chmod_nofollow(clone, 0o755)
    chown_tree_deploy(clone)
    separate = [] if hardlinks else ["--no-hardlinks"]
    result = _git(["clone", "-q", "--local", *separate, "--no-checkout", "--template=", "--",
                   str(source), str(clone)], source, timeout=timeout)
    if result.returncode != 0:
        detail = f"git exited {result.returncode}"  # remote stderr can contain credentials
        check = f"git -C {shlex.quote(str(source))} fsck"
        raise GitRefError(f"Cloning the pinned commit failed: {detail}. Run `{check}` "
                          "as deploy, check source/destination permissions, then repeat the operation.")
    _refuse_filters(clone, sha)
    checkout_detached(clone, sha)


def _assigns_filter(attributes: str) -> bool:
    """Whether a .gitattributes text sets `filter=` on a pattern or in a
    macro (`[attr]lfs filter=lfs ...`); comments and unsets do not."""
    for line in attributes.splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#") \
                and any(f.startswith("filter=") for f in fields[1:]):
            return True
    return False


def _refuse_filters(clone: Path, sha: str) -> None:
    listing = _git(["ls-tree", "-r", "-z", "--name-only", "--end-of-options", sha], clone)
    if listing.returncode != 0:
        raise GitRefError(f"cannot list the files of {sha}: {listing.stderr.strip()}")
    for name in listing.stdout.split("\0"):
        if name != ".gitattributes" and not name.endswith("/.gitattributes"):
            continue
        blob = _git(["cat-file", "blob", "--end-of-options", f"{sha}:{name}"], clone)
        if blob.returncode != 0:
            raise GitRefError(f"cannot read {name} at {sha}: {blob.stderr.strip()}")
        if _assigns_filter(blob.stdout):
            raise GitRefError(
                f"{name} assigns a git filter (Git LFS, say) at {sha}. boxmunge's own "
                f"checkouts of a commit (the staged release, and the isolation check of a "
                f"deploy while a release is staged) run no filter drivers, so they would "
                f"not have the files production's checkout has. Use a commit without "
                f"filter attributes, or unstage and deploy it with prod-deploy")


def _refuse_foreign_copies(project_dir: Path, made: Collection[str]) -> None:
    """A top-level ``-staging`` entry that is not box state or staging's
    copy (staging_copies) would be copied into the staged release as code:
    refused, as a bundle's is (bundle.check_bundle_contents)."""
    from boxmunge.bundle import STAGING_SUFFIX, STAGING_SUFFIX_REASON
    from boxmunge.staging_copies import is_staging_copy, production_view
    dirs = production_view(project_dir)
    state = dirs.box_state()
    foreign = sorted(n for n in os.listdir(project_dir) if n.endswith(STAGING_SUFFIX)
                     and n not in state and not is_staging_copy(n, dirs, made))
    if foreign:
        raise GitRefError(f"{project_dir}: {', '.join(foreign)}: {STAGING_SUFFIX_REASON} "
                          f"(a git stage copies the project directory's release files "
                          f"into the staged release)")


def copy_project_entries(project_dir: Path, release: Path, target: GitTarget) -> None:
    """Production's release-code entries other than repo/ (.env, project.env,
    boxmunge-scripts/, operator-placed files) are copied verbatim, links as
    links and never through one (fs_nofollow.copy_entry_nofollow); a link
    into repo/ (production's are absolute) is recreated as a relative link
    to the slot's repo/. For a nested ``target`` (a manifest recorded in a
    subdirectory), manifest.yml and compose.yml are not production's: each
    is a relative link to the target's file in the slot's repo/, when the
    staged commit has it, as production's own links name the target's
    files. Box state and staging's ``-staging`` copies stay in the project
    dir (materialise refused any other ``-staging`` entry). The current
    slot is not read (a re-stage replaces it). materialise then refreshes
    boxmunge-scripts/ from the staged commit, when it has one."""
    from boxmunge.bundle import STAGING_SUFFIX
    from boxmunge.git_target import LINKED_FILES
    from boxmunge.release import project_data_dirs
    state = project_data_dirs(project_dir, with_staged=False).box_state()
    linked = () if target.is_default else LINKED_FILES
    repo = os.path.normpath(project_dir / "repo")
    src = open_dir_path(project_dir)
    try:
        dest = open_dir_path(release)
        try:
            for name in linked:
                if os.path.lexists(release / target.link_text(name)):
                    os.symlink(target.link_text(name), name, dir_fd=dest)
            for name in sorted(os.listdir(src)):
                if name in state or name.endswith(STAGING_SUFFIX) or name in linked:
                    continue  # box state, staging's copy of it (checked above), or linked
                if stat.S_ISLNK(os.stat(name, dir_fd=src, follow_symlinks=False).st_mode):
                    into = os.path.normpath(os.path.join(project_dir,
                                                         os.readlink(name, dir_fd=src)))
                    if into == repo or into.startswith(repo + os.sep):
                        os.symlink(os.path.relpath(into, project_dir), name, dir_fd=dest)
                        continue
                copy_entry_nofollow(src, name, dest)
        finally:
            os.close(dest)
    finally:
        os.close(src)


def _refuse_escaping_links(release: Path) -> None:
    root = os.path.realpath(release)
    for dirpath, dirnames, filenames in os.walk(release):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            if not os.path.islink(path):
                continue
            real = os.path.realpath(path)
            if real != root and not real.startswith(root + os.sep):
                raise GitRefError(
                    f"{os.path.relpath(path, release)} is a link that resolves outside the "
                    f"staged release (to {real}); staging runs only from the staged tree. "
                    f"Make it a relative link that stays inside the repository or the "
                    f"project's release files")
