# SPDX-License-Identifier: Apache-2.0
"""Which manifest of its repository a git project deploys (its target).

A git project's manifest is ``manifest.yml`` at the top of its repository,
or, recorded at registration, a ``manifest.yml`` in a subdirectory
(``deploy/uat/manifest.yml``). The manifest's directory is the project's
root inside the repository: its ``compose.yml`` and ``boxmunge-scripts/``
are looked up there, never anywhere else.

The path is operator state, kept as ``git_manifest`` in the project's deploy
record (``state/deploy/<p>.json``) only when it is not the default; a commit
never chooses it. Every read validates it again: a value that is not a valid
path is a StateError naming the file, never read as the default.

Files are read from the commit (git ls-tree and cat-file), never from the
work tree. Every component of a path must be what the layout needs in that
commit: a directory (a tree) on the way, a regular file at the end. A
symbolic link, a submodule or a missing entry at any component is refused,
naming the component and the commit (and the ref, where there is one).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge import git_slot
from boxmunge.commit_scripts import SCRIPTS
from boxmunge.git_slot import GitRefError
from boxmunge.project_yaml import PROJECT_YAML_LIMIT_BYTES
from boxmunge.state import StateError, read_state, write_state

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

DEFAULT_MANIFEST = "manifest.yml"
# The project dir's links to the target's files (`<p>/<name>`), and a
# staged release's (`release/<name>`).
LINKED_FILES = (DEFAULT_MANIFEST, "compose.yml")
STATE_KEY = "git_manifest"
MAX_PATH_BYTES = 255
MAX_COMPONENTS = 8
_COMPONENT = re.compile(r"[A-Za-z0-9._-]+")
_OID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")   # SHA-1 or SHA-256 object names
_REGULAR_MODES = ("100644", "100755")
_TREE_MODE = "040000"
_LINK_MODE = "120000"
_GITLINK_MODE = "160000"


def _component_problem(part: str) -> str | None:
    if part == "":
        return "has an empty component (a leading, doubled or trailing '/')"
    if not _COMPONENT.fullmatch(part):
        return (f"has a component {part!r} with a character other than ASCII letters, "
                f"digits, '.', '_' and '-'")
    if part in (".", ".."):
        return f"has a {part!r} component"
    if part.startswith("-"):
        return f"has a component {part!r} that starts with '-'"
    if part.endswith("."):
        return f"has a component {part!r} that ends with '.'"
    if part.lower() == ".git":
        return "names the repository's .git directory"
    if part == SCRIPTS:
        return f"has a {SCRIPTS} component (the project's scripts directory)"
    return None


def _rel_problem(raw: object) -> str | None:
    """Why `raw` is not a path boxmunge reads inside a repository, or None.
    Nothing is normalised: anything that would need it is refused, so the
    path is used exactly as given."""
    if not isinstance(raw, str):
        return f"is not a string ({type(raw).__name__})"
    if not raw:
        return "is empty"
    if not raw.isascii():
        return "has a character that is not ASCII"
    if len(raw.encode()) > MAX_PATH_BYTES:
        return f"is longer than {MAX_PATH_BYTES} bytes"
    if raw.startswith("/"):
        return "is absolute: give the path inside the repository (deploy/uat/manifest.yml)"
    parts = raw.split("/")
    if len(parts) > MAX_COMPONENTS:
        return f"has more than {MAX_COMPONENTS} components"
    for part in parts:
        problem = _component_problem(part)
        if problem:
            return problem
    return None


def _path_problem(raw: object) -> str | None:
    """Why `raw` is not a manifest path, or None."""
    problem = _rel_problem(raw)
    if problem:
        return problem
    if str(raw).rsplit("/", 1)[-1] != DEFAULT_MANIFEST:
        return f"does not end in /{DEFAULT_MANIFEST} (the manifest's file name is {DEFAULT_MANIFEST})"
    return None


@dataclass(frozen=True)
class GitTarget:
    """A validated manifest path inside a git project's repository; a
    GitTarget with an invalid path cannot be made (ValueError)."""
    manifest: str = DEFAULT_MANIFEST

    def __post_init__(self) -> None:
        problem = _path_problem(self.manifest)
        if problem:
            raise ValueError(f"manifest path {self.manifest!r} {problem}")

    @property
    def is_default(self) -> bool:
        return self.manifest == DEFAULT_MANIFEST

    @property
    def parts(self) -> tuple[str, ...]:
        return tuple(self.manifest.split("/"))

    @property
    def dir(self) -> str:
        """The manifest's directory inside the repository; "" for the top."""
        return "/".join(self.parts[:-1])

    def repo_rel(self, name: str) -> str:
        """`name` in the manifest's directory, relative to the repository."""
        return f"{self.dir}/{name}" if self.dir else name

    def link_text(self, name: str) -> str:
        """`name` in the manifest's directory, relative to the project dir."""
        return f"repo/{self.repo_rel(name)}"

    def control_entries(self) -> tuple[str, ...]:
        """The release-code entries the target names, relative to the project dir."""
        return (self.link_text(DEFAULT_MANIFEST), self.link_text("compose.yml"),
                self.link_text(SCRIPTS))


def parse_manifest_path(raw: str) -> GitTarget:
    """The target `raw` names. Raises ValueError with the reason."""
    return GitTarget(raw)


def recorded_target(paths: BoxPaths, project: str) -> GitTarget:
    """The target recorded at registration; the default when none is.
    Raises StateError, naming the file, for a recorded value that is not a
    valid path (or a deploy record that cannot be read)."""
    path = paths.project_deploy_state(project)
    state = read_state(path)
    if STATE_KEY not in state:
        return GitTarget()
    try:
        return GitTarget(state[STATE_KEY])
    except ValueError as e:
        raise StateError(f"{path}: {STATE_KEY}: {e}. It is set when the project is "
                         f"registered; correct it to the repository path of the project's "
                         f"manifest, then retry") from e


def record_target(paths: BoxPaths, project: str, target: GitTarget) -> None:
    """Record `target` in the project's deploy record. The default is
    recorded as no key, so a project registered before targets existed and
    one registered with the default read the same."""
    path = paths.project_deploy_state(project)
    state = read_state(path)
    if target.is_default:
        if STATE_KEY not in state:
            return
        del state[STATE_KEY]
    else:
        state[STATE_KEY] = target.manifest
    write_state(path, state)


@dataclass(frozen=True)
class _Entry:
    mode: str
    kind: str
    oid: str
    size: int | None   # None for a tree or a gitlink


def _tree_entries(repo: Path, sha: str, rels: list[str]) -> dict[str, _Entry]:
    """`sha`'s entries at exactly `rels` (each already validated), by name.
    A name git lists differently (another case, say) is not one of them.
    -t lists a directory on the way to a deeper path, not only its contents."""
    result = git_slot._git(["ls-tree", "-z", "-l", "-t", "--full-tree", "--end-of-options", sha,
                            "--", *rels], repo)
    if result.returncode != 0:
        raise GitRefError(f"cannot list {', '.join(rels)} at {sha}: {result.stderr.strip()}")
    entries: dict[str, _Entry] = {}
    for line in filter(None, result.stdout.split("\0")):
        meta, tab, name = line.partition("\t")
        fields = meta.split()
        if not tab or len(fields) != 4 or not _OID.fullmatch(fields[2]):
            raise GitRefError(f"git ls-tree at {sha} listed an entry boxmunge cannot read: "
                              f"{line[:200]!r}")
        if name in entries:
            # A tree git itself would not write: which entry would a checkout use?
            raise GitRefError(f"{name} is listed twice in commit {sha}; refusing a tree "
                              f"with duplicate names")
        mode, kind, oid, size = fields
        entries[name] = _Entry(mode, kind, oid, int(size) if size.isdigit() else None)
    return entries


def _prefixes(rel: str) -> list[str]:
    parts = rel.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def _at(sha: str, ref: str | None) -> str:
    return f"{sha} ({ref})" if ref else sha


def _require_tree(entries: dict[str, _Entry], rel: str, sha: str, ref: str | None,
                  missing: str) -> None:
    entry = entries.get(rel)
    if entry is None:
        raise GitRefError(f"{rel} is not in commit {_at(sha, ref)}{missing}")
    if entry.mode != _TREE_MODE:
        raise GitRefError(f"{rel} at {_at(sha, ref)} is {_not_a('directory', entry)}. "
                          f"boxmunge reads a git project's files from the commit without "
                          f"following links: commit {rel}/ as a directory of the repository, "
                          f"then deploy or stage that commit")


def _require_blob(entries: dict[str, _Entry], rel: str, sha: str, ref: str | None,
                  missing: str) -> _Entry:
    entry = entries.get(rel)
    if entry is None:
        raise GitRefError(f"{rel} is not in commit {_at(sha, ref)}{missing}")
    if entry.mode not in _REGULAR_MODES:
        raise GitRefError(f"{rel} at {_at(sha, ref)} is {_not_a('regular file', entry)}. "
                          f"boxmunge reads a git project's {rel} without following links: "
                          f"commit the file itself (not a link to it), then deploy or stage "
                          f"that commit")
    return entry


def _not_a(what: str, entry: _Entry) -> str:
    if entry.mode == _LINK_MODE:
        return "a symbolic link"
    if entry.mode == _GITLINK_MODE:
        return "a submodule (gitlink), which boxmunge does not check out"
    return f"not a {what} (mode {entry.mode})"


def _verified(repo: Path, sha: str, rels: list[str], ref: str | None,
              missing: str = "") -> dict[str, _Entry]:
    """`sha`'s entries for `rels`, each reached through directories only:
    every component on the way is checked, outermost first, so the first
    one that is a link (or missing) is the one named."""
    dirs = sorted({p for rel in rels for p in _prefixes(rel)}, key=lambda p: p.count("/"))
    entries = _tree_entries(repo, sha, [*dirs, *rels])
    for prefix in dirs:
        _require_tree(entries, prefix, sha, ref, missing)
    return entries


def require_target_files(repo: Path, sha: str, target: GitTarget,
                         ref: str | None = None) -> None:
    """Refuse a commit whose target files are not what boxmunge reads,
    from the commit before anything is checked out: every directory on
    the way a directory, the manifest and compose.yml regular files and
    boxmunge-scripts/, when there, a directory.

    The default target keeps the check it has always had: its
    compose.yml and manifest.yml must be regular files, a missing one is
    left for validation to name, and boxmunge-scripts/ is checked at
    checkout (commit_scripts). A nested target's files must all be there."""
    git_slot._require_full_sha(sha, "check")
    if target.is_default:
        _require_top_level_files(repo, sha)
        return
    missing = (f". This project reads its manifest from {target.manifest} (recorded at "
               f"registration): deploy or stage a commit that has it")
    files = [target.repo_rel(DEFAULT_MANIFEST), target.repo_rel("compose.yml")]
    scripts = target.repo_rel(SCRIPTS)
    entries = _verified(repo, sha, [*files, scripts], ref, missing)
    for rel in files:
        _require_blob(entries, rel, sha, ref, missing)
    if scripts in entries:
        _require_tree(entries, scripts, sha, ref, missing)


_TOP_LEVEL_FILES = ("compose.yml", "manifest.yml")


def _require_top_level_files(repo: Path, sha: str) -> None:
    result = git_slot._git(["ls-tree", "-z", "--end-of-options", sha, "--",
                            *_TOP_LEVEL_FILES], repo)
    if result.returncode != 0:
        raise GitRefError(f"cannot list {', '.join(_TOP_LEVEL_FILES)} at {sha}: "
                          f"{result.stderr.strip()}")
    for entry in filter(None, result.stdout.split("\0")):
        meta, _, name = entry.partition("\t")
        mode = meta.split(" ", 1)[0]
        if mode not in _REGULAR_MODES:
            what = "a symbolic link" if mode == _LINK_MODE else f"not a regular file (mode {mode})"
            raise GitRefError(
                f"{name} at {sha} is {what}. boxmunge reads a git project's {name} "
                f"without following links: commit the file itself at the top of the "
                f"repository (not a link to it), then deploy or stage that commit")


def show_target_blob(repo: Path, sha: str, rel: str, *,
                     limit: int = PROJECT_YAML_LIMIT_BYTES) -> str:
    """The text of `rel` as committed at `sha` (not the work tree's), with
    every component checked as require_target_files does and the file
    refused past `limit` bytes before it is read."""
    git_slot._require_full_sha(sha, f"read {rel!r} at")
    problem = _rel_problem(rel)
    if problem:
        raise GitRefError(f"refusing to read {rel!r} at {sha}: the path {problem}")
    entry = _require_blob(_verified(repo, sha, [rel], None), rel, sha, None, "")
    if entry.size is None:
        raise GitRefError(f"git listed no size for {rel} at {sha}")
    if entry.size > limit:
        raise GitRefError(f"{rel} at {sha} is {entry.size} bytes, over the {limit}-byte "
                          f"limit for a file boxmunge reads from a commit")
    # The listed size is git's word for the object; the read is bounded on
    # its own, so a blob larger than listed (a replace ref, say) is stopped
    # at the limit, not held in memory.
    try:
        result = git_slot._git_bytes(["cat-file", "blob", "--end-of-options", entry.oid],
                                     repo, limit=limit)
    except GitRefError as e:
        raise GitRefError(f"cannot read {rel} at {sha}: {e}") from e
    if result.returncode != 0:
        raise GitRefError(f"cannot read {rel} at {sha}: {result.stderr.strip()}")
    try:
        return result.stdout.decode()
    except UnicodeDecodeError as e:
        raise GitRefError(f"{rel} at {sha} is not UTF-8 text: {e}") from e


def _where(repo: Path, sha: str, target: GitTarget) -> Path:
    return Path(f"{repo}@{sha}:{target.manifest}")


def manifest_as_written_at(repo: Path, sha: str, target: GitTarget) -> dict[str, Any]:
    """The target's manifest as committed at ``sha``, exactly as written
    (not migrated), for validating the author's file. Raises ManifestError,
    naming it, when it cannot be read."""
    import yaml

    from boxmunge.manifest import ManifestError
    where = _where(repo, sha, target)
    try:
        doc = yaml.safe_load(show_target_blob(repo, sha, target.manifest))
    except GitRefError as e:
        raise ManifestError(f"Cannot read manifest {where}: {e}") from e
    except yaml.YAMLError as e:
        raise ManifestError(f"Manifest is not valid YAML: {where}: {e}") from e
    if not isinstance(doc, dict):
        raise ManifestError(f"Manifest is not a YAML mapping: {where}")
    return doc


def manifest_at(repo: Path, sha: str, target: GitTarget) -> dict[str, Any]:
    """The target's manifest as committed at ``sha``, loaded in memory at
    the current schema. Raises ManifestError, naming it, when it cannot be
    read."""
    from boxmunge.manifest import at_current_schema
    return at_current_schema(manifest_as_written_at(repo, sha, target),
                             _where(repo, sha, target))


def links_to_target(tree: Path, name: str, target: GitTarget) -> bool:
    """True if ``tree/<name>`` is a link naming exactly the target's file in
    ``tree/repo/``: as add-git-project writes it (absolute) or as
    relink_advice and a staged slot do (``repo/<dir>/<name>``). Judged on
    the link's exact text, never followed or normalised: a ``.`` or ``..``
    component, a doubled or trailing ``/`` or another directory's file is
    not one (``..`` after a component that is a link leaves it)."""
    path = tree / name
    if not os.path.islink(path):
        return False
    return os.readlink(path) in (target.link_text(name), str(tree / target.link_text(name)))


def project_env_note(repo: Path, sha: str, target: GitTarget) -> str | None:
    """A one-line NOTE when commit `sha` has a project.env in the target's
    folder (boxmunge never reads it), else None."""
    rel = target.repo_rel("project.env")
    if rel not in _tree_entries(repo, sha, [rel]):
        return None
    return (f"NOTE: the commit has {rel}, which boxmunge does not read: move its values to "
            f"the compose.yml environment: or set them with 'secrets set <project> KEY=value'.")
