# SPDX-License-Identifier: Apache-2.0
"""Bind mounts may not let a container change what boxmunge reads.

Root reads a project's files long after deploy validated them: timers and
upgrades re-run `docker compose up` on compose.yml, `.env` and the
generated overlays, deploy runs the manifest's pre_deploy command (and the
scripts a git commit installs), and rollback reinstalls the kept releases.
A container that could write any of those would hand root a compose file
nobody validated (`privileged: true`, `/:/host`) on its next recreate. The
backups directory is boxmunge's too: its snapshots and their temps are
written and read there as deploy or root, by the system container's age
among others, which sees all of /projects. So a read-write bind mount may
not be the project directory, be or contain one of those entries, or lie
inside one. Mounting them read-only is fine; data/ is the box-owned entry
meant for a container to write.

A container that can write the directory holding a bind source can swap
that source for a symlink, and Docker follows it the next time the
container starts, including a start by its restart policy, which no
boxmunge check sees. So no bind source may lie inside a read-write one.
The same holds for a build's local inputs (context, Dockerfile, additional
contexts): the builder resolves a context root through a symlink, so a
container that swaps `./data/ctx` for a link to another project bakes that
project's files into an image it then runs. The rule is judged on the
declared paths, not on what exists at validation: a bundle is validated
before its `./data` exists.
(Between production and staging, `stage` refuses any bind source either
one shares with or nests inside the other: staging_isolation.)

Unlike the hardening rules these are not relaxed by `security.profile:
off`: they protect the platform, not the container.
"""
from __future__ import annotations

import os
import re
import shlex
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, NamedTuple

from boxmunge.compose_build import local_build_inputs
from boxmunge.compose_mounts import (
    file_entries, path_within, project_rel, service_bind_entries,
)

if TYPE_CHECKING:
    from boxmunge.git_target import GitTarget

_READ_AS_ROOT = "a file boxmunge reads when it restarts the project as root"
_PRE_DEPLOY = ("code the deploy.pre_deploy command runs, which deploy runs on the host on "
               "every deploy")
_TOP_LEVEL = ("top-level code the deploy.pre_deploy command may load on the host; "
              "keep writable data under ./data or move the hook into a code subdirectory")
_COMMIT_SCRIPTS = ("the commit's scripts, which every checkout installs as "
                   "boxmunge-scripts/ for deploy to run")

# Project entries boxmunge reads, runs or writes, relative to the project
# directory, each with why a container may not write it. Every box-owned
# entry (bundle.BOX_OWNED_ENTRIES, BOXMUNGE_ENTRIES) but data/ is here.
# repo/.git, not repo/: git runs hooks from it on the next deploy's fetch.
# The entries of a git project's target directory are target_entries'.
CONTROL_ENTRIES: dict[str, str] = {
    **{name: _READ_AS_ROOT for name in (
        "compose.yml", "manifest.yml", ".env", "project.env", "secrets.env",
        "compose.boxmunge.yml", "caddy.override.conf", "caddy.staging.override.conf",
        "identity.env", "identity-staging.env",
        "security", ".releases",
        "boxmunge-scripts", "repo/.git")},
    # age (in the system container: deploy, all of /projects read-write, the
    # backup key) reads and writes its temps here by name.
    "backups": "the project's encrypted snapshots and their plaintext temps, which "
               "boxmunge writes and restores from as deploy or root",
}
# Entries protected since 0.12 (audit 2026-11-30), with the pre_deploy
# script and the commit's scripts: an installed release that mounts one
# read-write keeps starting, with an alert (installed=True); deploy, stage
# and validate refuse it.
_SINCE_0_12 = frozenset({"backups"})
# The directories among them: guarded by these rules, never content-hashed.
CONTROL_DIRS = frozenset({"security", ".releases", "boxmunge-scripts", "repo/.git",
                          "backups"})


def pre_deploy_command(manifest: dict[str, Any]) -> str | None:
    """The manifest's deploy.pre_deploy command, or None. Its type is
    validate_manifest's to refuse (manifest_fields)."""
    deploy = manifest.get("deploy")
    hook = deploy.get("pre_deploy") if isinstance(deploy, dict) else None
    return hook if isinstance(hook, str) else None


# What separates the words of a shell command passed as one argument
# (`sh -c 'cd ops && ./migrate.sh'`); its code is not parsed further.
_SHELL_BREAKS = re.compile(r"[\s;&|()<>`'\"]+")
# `NAME=value`: an environment assignment, whose value alone may be a path.
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _hook_words(hook: str) -> list[tuple[bool, str]]:
    """(is the program, word) for each word a pre_deploy command could name
    a project path with: each word (but a `VAR=value` one), the value of a
    `--opt=value` or `VAR=value` word, each word of an argument holding shell code, and the
    top package of `-m pkg.mod`. A word starting with `-` is an option, not
    a path."""
    words = []
    split = shlex.split(hook)
    for i, word in enumerate(split):
        parts = _SHELL_BREAKS.split(word) if any(c.isspace() for c in word) else [word]
        for part in parts:
            if part and not part.startswith("-") and not _ASSIGNMENT.match(part):
                words.append((i == 0 and part == word, part))
            if "=" in part:
                words.append((False, part.split("=", 1)[1]))
        if i > 0 and split[i - 1] == "-m":
            words.append((False, word.split(".", 1)[0]))
    return words


def _under_data(rel: str) -> bool:
    return path_within(rel, "data")


def _kind(rel: str, dirs: tuple[Path, ...]) -> bool | None:
    """Whether `rel` is a directory in the first of `dirs` that has it;
    None when none does."""
    for base in dirs:
        try:
            return stat.S_ISDIR(os.lstat(base / rel).st_mode)
        except (FileNotFoundError, NotADirectoryError):
            continue
    return None


def pre_deploy_files(hook: str | None, base_dir: Path,
                     project_dir: Path | None = None) -> list[Path]:
    """The project paths a ``deploy.pre_deploy`` command (run without a
    shell from the project directory) runs or reads code from, under
    ``base_dir``: its program when that is a path, every word
    (_hook_words) naming a path in the project, whether a file, a directory
    (`make -C ops`) or nothing yet, and the directory of the program and of
    the first argument naming a file (`python3 tools/migrate.py`: what they
    import lies beside them). A word is a path when it contains `/` or
    names something in ``base_dir`` or ``project_dir``; an absolute one
    counts when it lies in either. ``project_dir`` is the project directory
    a bundle under intake will be installed in (by default ``base_dir``):
    looking in both judges a bundle as its installed release is judged. A
    bare program is looked up on PATH. Under data/, the box-owned entry a
    container writes, an argument counts only as an existing file: a
    directory argument there (`./seed.sh data`) is input, not code. The
    project directory itself represents all its entries except data/ when
    the program or first file is at top level, or Python runs a module.
    Raises ValueError when shlex cannot split the command."""
    if not hook:
        return []
    dirs = tuple(dict.fromkeys((base_dir, project_dir or base_dir)))
    words = [part for word in shlex.split(hook) for part in _SHELL_BREAKS.split(word) if part]
    modules: list[str] = []
    for i, word in enumerate(words):
        if not re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", os.path.basename(word)):
            continue
        for j in range(i + 1, len(words)):
            option = re.fullmatch(r"-[bBdEhiIOPqRsSuvV]*m(.*)", words[j])
            if option:
                name = option[1] or (words[j + 1] if j + 1 < len(words) else "")
                modules.append(name.split(".", 1)[0])
    rels: list[str] = [".", *(name for name in modules if name)] if modules else []
    beside_file = False
    for program, word in _hook_words(hook):
        if os.path.isabs(word):
            found = sorted(_project_rels(word, base_dir, project_dir or base_dir))
        elif "/" in word or (not program and _kind(word, dirs) is not None):
            found = [os.path.normpath(word)]
        else:
            continue  # a bare program, or an ordinary argument
        for rel in found:
            if rel in (".", "..") or rel.startswith(".." + os.sep):
                continue
            kind = _kind(rel, dirs)
            if not program and _under_data(rel) and kind is not False:
                continue
            rels.append(rel)
            first_file = not program and kind is not True and not beside_file
            beside_file = beside_file or first_file
            parent = os.path.dirname(rel)
            if (program or first_file) and not _under_data(parent):
                rels.append(parent or ".")
    return [base_dir / rel for rel in dict.fromkeys(rels)]


def _within(path: str, root: str) -> bool:
    """path_within for project-relative paths, where `.` is the project
    directory and holds them all."""
    return root == "." or path_within(path, root)


def _project_rels(path: str, base_dir: Path, project_dir: Path) -> set[str]:
    """Where an absolute path lies, relative to the project, in both its
    spelled and symlink-resolved forms. A path under `base_dir` (where the
    compose file is validated, which during intake is not the project
    directory yet) is relative to it; any other one to the project dir."""
    rels: set[str] = set()
    for form in {os.path.abspath(path), os.path.realpath(path)}:
        for root in (base_dir, project_dir):
            rel = project_rel(form, root, literal=True)
            if rel is not None:
                rels.add(rel)
                break
    return rels


def service_binds(doc: dict[str, Any], base_dir: Path) -> list[tuple[str, str, str, bool]]:
    """(user, what, absolute source, read-write) for every host path the
    model mounts or builds from: service bind mounts, the files of top-level
    secrets and configs (mounted read-only), and each service's local build
    inputs (read, never written, by the builder)."""
    binds = []
    for svc_name, svc in (doc.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        binds += [(f"service {svc_name}", "bind source", bind.path, bind.read_write)
                  for bind in service_bind_entries(svc_name, svc, base_dir)]
        for what, path in local_build_inputs(svc.get("build"), base_dir):
            binds.append((f"service {svc_name}", what, path, False))
    binds += [(f"{bind.section} {bind.name}", "bind source", bind.path, False)
              for bind in file_entries(doc, base_dir)]
    return binds


class Protected(NamedTuple):
    why: str
    tolerated: bool  # an installed release mounting it still starts, alerted
    # What deploy runs (the pre_deploy script, a commit's scripts): never
    # tolerated by an operation that runs the pre_deploy hook (rollback).
    runs: bool = False


class BindProblems(NamedTuple):
    """`refused`: what stops the deploy or start. `tolerated`: what an
    installed release may keep (installed=True), to be logged and alerted."""
    refused: list[str]
    tolerated: list[str]


def target_entries(target: GitTarget) -> dict[str, Protected]:
    """The entries of a git project's checkout that boxmunge reads or runs
    for its target (git_target), relative to the project directory: the
    manifest and compose.yml it reads as root (the project's own links lead
    there), and the commit's scripts every checkout installs (commit_scripts),
    which the pre_deploy hook may run. The top level's scripts are protected
    since 0.12, so tolerated for an installed release; a nested target's
    cannot predate the rule, so they never are."""
    manifest, compose, scripts = target.control_entries()
    return {manifest: Protected(_READ_AS_ROOT, False),
            compose: Protected(_READ_AS_ROOT, False),
            scripts: Protected(_COMMIT_SCRIPTS, target.is_default, True)}


def _protected(base_dir: Path, project_dir: Path, read_files: Iterable[Path],
               run_files: Iterable[Path] = (), *, target: GitTarget) -> dict[str, Protected]:
    """Project-relative path of each protected entry, with why."""
    protected: dict[str, Protected] = {}
    entries = [(base_dir / e, Protected(why, e in _SINCE_0_12))
               for e, why in CONTROL_ENTRIES.items()]
    entries += [(base_dir / e, prot) for e, prot in target_entries(target).items()]
    for path, prot in (entries + [(p, Protected(_READ_AS_ROOT, False)) for p in read_files]
                       + [(p, Protected(_TOP_LEVEL if p == base_dir else _PRE_DEPLOY,
                                        True, True)) for p in run_files]):
        for rel in _project_rels(str(path), base_dir, project_dir):
            protected.setdefault(rel, prot)
    return protected


def _own_file_hits(rels: set[str], protected: dict[str, Protected]) -> list[str]:
    return sorted(p for p in protected for rel in rels
                  if (_within(p, rel) or _within(rel, p))
                  and not (p == "." and protected[p].why == _TOP_LEVEL and _under_data(rel)))


def _named(hits: list[str]) -> str:
    """The hit a refusal names: the first that holds no other one (the
    script, not the directory it lies in)."""
    return next(h for h in hits if not any(o != h and _within(o, h) for o in hits))


def _bind_problems(
    binds: list[tuple[str, str, str, bool]], base_dir: Path, project_dir: Path,
    protected: dict[str, Protected], *, installed: bool, runs_pre_deploy: bool = False,
) -> BindProblems:
    """`binds`: (user, what, absolute source, read-write), checked against
    the control files and for nesting inside each other."""
    located = [(user, what, src, rw, _project_rels(src, base_dir, project_dir))
               for user, what, src, rw in binds]
    problems = BindProblems([], [])
    for user, _what, src, rw, rels in located:
        if not rw:
            continue
        hits = _own_file_hits(rels, protected)
        if not hits:
            continue
        strict = [h for h in hits if not protected[h].tolerated
                  or (runs_pre_deploy and protected[h].runs)]
        hit = _named(strict or hits)
        what = "the project directory" if "." in rels else src
        (problems.tolerated if installed and not strict else problems.refused).append(
            f"{user}: mounts {what} read-write, which would let the "
            f"container rewrite {hit}, {protected[hit].why}. Mount it "
            f"read-only (append "
            f"':ro'), and mount a data subdirectory such as ./data "
            f"read-write instead."
        )
    for user, _what, src, rw, rels in located:
        if not rw:
            continue
        for other_user, other_what, other_src, _, other_rels in located:
            if any(o != r and _within(o, r) for o in other_rels for r in rels):
                problems.refused.append(
                    f"{other_user}: {other_what} {other_src} lies inside "
                    f"{src}, which {user} mounts read-write, so that "
                    f"container could replace it with a symlink to any host "
                    f"path, which Docker would follow the next time it starts "
                    f"the container or builds the image. Mount sibling "
                    f"directories (./data, ./uploads) instead of one inside "
                    f"another, and keep a secrets/configs file outside every "
                    f"directory a service mounts read-write, and every build "
                    f"context, Dockerfile and additional context too."
                )
    return problems


def own_file_problems(
    doc: dict[str, Any], base_dir: Path, project_dir: Path, read_files: Iterable[Path],
    *, target: GitTarget, in_place: bool = False, run_files: Iterable[Path] = (),
    installed: bool = False, runs_pre_deploy: bool = False,
) -> BindProblems:
    """Every bind mount that would let a container change what boxmunge
    reads, or redirect another mount. `read_files` are the compose, include,
    extends, env and label files the compose file makes Compose read;
    `run_files` the files deploy runs (pre_deploy_files); `target` the
    project's git target, whose checkout entries are protected too
    (target_entries).

    By default `base_dir` stands in for the project dir the release will be
    installed in (a bundle under intake). `in_place`: the model runs from
    `base_dir` where it is (staging, from the slot's release inside
    `.releases`), so every path is located where it really lies.

    `installed`: the release is already installed (a start of it, a
    rollback to it): an entry protected since 0.12 is tolerated, not
    refused, unless `runs_pre_deploy` (a rollback runs the hook next) and
    it is something the hook runs."""
    stand_in = project_dir if in_place else base_dir
    protected = _protected(stand_in, project_dir, read_files, run_files, target=target)
    return _bind_problems(service_binds(doc, base_dir), stand_in, project_dir, protected,
                          installed=installed, runs_pre_deploy=runs_pre_deploy)


def container_bind_problems(
    container_binds: Iterable[tuple[str, bool]], project_dir: Path,
    read_files: Iterable[Path], *, target: GitTarget,
) -> BindProblems:
    """Run the own-file and nesting rules over the bind mounts a project's
    EXISTING containers hold (abs source, read-write). This catches a
    project deployed before these rules, whose container already mounts the
    project directory (or a control file) read-write: the record alone would
    bless that mount, so the running state is inspected directly. These
    containers exist, so an entry protected since 0.12 is tolerated."""
    protected = _protected(project_dir, project_dir, read_files, target=target)
    binds = [("an existing container", "bind source", src, rw) for src, rw in container_binds]
    return _bind_problems(binds, project_dir, project_dir, protected, installed=True)


_RELEASE_CODE = "release code, which the deploy.pre_deploy hook may run"


class HeldWrite(NamedTuple):
    """A read-write bind mount a live container holds over what a release
    about to run has the host run or read."""
    service: str
    container: str
    source: str
    hit: str  # the project-relative entry it holds or lies inside
    why: str


def writable_sources(doc: dict[str, Any], base_dir: Path, project_dir: Path) -> set[str]:
    """Project-relative path of every source the model in `base_dir` (the
    project directory once installed) mounts read-write."""
    return {rel for _user, _what, src, rw in service_binds(doc, base_dir) if rw
            for rel in _project_rels(src, base_dir, project_dir)}


def held_write_problems(
    held: Iterable[tuple[str, str, str]], doc: dict[str, Any], base_dir: Path,
    project_dir: Path, read_files: Iterable[Path], run_files: Iterable[Path],
    code_rels: Iterable[str] = (), *, target: GitTarget,
) -> list[HeldWrite]:
    """The read-write bind mounts in `held` ((service, container, absolute
    source) for the project's live containers) through which a container of
    the replaced release could change what the release in `base_dir` (`doc`,
    its resolved model; `base_dir` is the project directory once it is
    installed) has the host read or run before its own containers replace
    them: its compose and env files (`read_files`), what its pre_deploy hook
    runs (`run_files`), a control entry (but one only tolerated since 0.12
    that the hook does not run), the root of a build input, a bind source
    or secrets/configs file inside the mount (the nesting rule, across the
    two releases), and `code_rels` (its project-relative code, given when it
    has a hook). A source `doc` mounts read-write too is the same mount
    before and after: own_file_problems judges it."""
    binds = service_binds(doc, base_dir)
    kept = writable_sources(doc, base_dir, project_dir)
    protected = {rel: prot for rel, prot
                 in _protected(base_dir, project_dir, read_files, run_files,
                               target=target).items()
                 if prot.runs or not prot.tolerated}
    for rel in code_rels:
        protected.setdefault(rel, Protected(_RELEASE_CODE, False, True))
    # (rel, why, at the mount itself too). A build input's root at or inside
    # the mount: the builder follows a link there, and a release's own data
    # mounts lie inside its `build: .` context. A bind source or file strictly
    # inside it: Docker follows a link there when it starts the container.
    nested = [(rel, f"the {what} of {user}, which the release's image build reads"
               if what != "bind source" else
               f"a {what} of {user}, which Docker follows through a link when it starts "
               f"the container", what != "bind source")
              for user, what, src, _rw in binds
              for rel in _project_rels(src, base_dir, project_dir)]
    found = []
    for service, container, source in held:
        rels = _project_rels(source, project_dir, project_dir)
        if not rels or rels & kept:
            continue
        own = _own_file_hits(rels, protected)
        # A named file before the code around it: the more telling one.
        told = [h for h in own if protected[h].why != _RELEASE_CODE] or own
        hits = [(_named(told), protected[_named(told)].why)] if told else []
        hits += sorted((rel, why) for rel, why, at in nested
                       if any(_within(rel, r) and (at or rel != r) for r in rels))
        if hits:
            found.append(HeldWrite(service, container, source, *hits[0]))
    return found
