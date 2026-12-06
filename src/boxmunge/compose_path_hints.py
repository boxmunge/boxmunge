# SPDX-License-Identifier: Apache-2.0
"""Hints for a nested git target's compose.yml whose relative paths look
written for the compose file's own directory.

Compose resolves a relative path in a git project's compose.yml against the
project directory, where the checkout is ``./repo`` (OPERATIONS.md, "A
manifest in a subdirectory"), not against the directory holding the file in
the repository. A ``./conf`` written beside ``deploy/uat/compose.yml`` is
``<p>/conf``, not ``<p>/repo/deploy/uat/conf``. Each relative source that is
missing under the project directory but present in the target's directory
gets one line naming the path it most likely meant. A hint, never a
refusal: a data directory with a placeholder in the repository is
legitimate.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from boxmunge.git_slot import GitRefError
from boxmunge.git_target import GitTarget


def _env_files(value: Any) -> list[Any]:
    items = value if isinstance(value, list) else [value]
    return [i.get("path") if isinstance(i, dict) else i for i in items]


def _volume_source(volume: Any) -> Any:
    if isinstance(volume, dict):
        return volume.get("source") if volume.get("type") == "bind" else None
    if isinstance(volume, str):
        return volume.split(":", 1)[0]
    return None


def _path_like(value: Any) -> bool:
    """A relative file path as written (``web``, ``./web``, ``a.env``): not
    absolute, interpolated, or a URL or git address (``:``)."""
    return (isinstance(value, str) and value != "" and not value.startswith(("/", "~"))
            and ":" not in value and "$" not in value)


def relative_sources(compose: Any) -> list[str]:
    """The relative paths the literal compose file names as build contexts,
    env files and secret or config files (bare or ``./``-prefixed), and as
    bind sources (``./x`` or ``../x``: a bare word there is a named
    volume), in file order, each once."""
    found: list[Any] = []
    binds: list[Any] = []
    services = compose.get("services") if isinstance(compose, dict) else None
    for svc in (services.values() if isinstance(services, dict) else ()):
        if not isinstance(svc, dict):
            continue
        build = svc.get("build")
        found.append(build.get("context") if isinstance(build, dict) else build)
        volumes = svc.get("volumes")
        binds += [_volume_source(v) for v in (volumes if isinstance(volumes, list) else ())]
        if "env_file" in svc:
            found += _env_files(svc["env_file"])
    for section in ("secrets", "configs"):
        entries = compose.get(section) if isinstance(compose, dict) else None
        for entry in (entries.values() if isinstance(entries, dict) else ()):
            found.append(entry.get("file") if isinstance(entry, dict) else None)
    binds = [b for b in binds if isinstance(b, str) and b.startswith(("./", "../"))]
    relative = [s for s in found + binds if _path_like(s)]
    return list(dict.fromkeys(relative))


def relative_path_hints(project_dir: Path, compose: Any, target: GitTarget) -> list[str]:
    """One line per relative source of `compose` (the target's compose.yml,
    parsed) that is missing under `project_dir` but present in the target's
    directory of its checkout. None for the default target, whose directory
    is the top of the checkout. Only names are looked up; nothing is read."""
    if target.is_default:
        return []
    hints = []
    for source in relative_sources(compose):
        rel = os.path.normpath(source)
        if rel == ".." or rel.startswith("../"):
            continue   # outside the project dir (validation names it)
        if os.path.lexists(project_dir / rel):
            continue
        if os.path.lexists(project_dir / "repo" / target.dir / rel):
            hints.append(f"compose.yml: {source!r} is relative to the project directory "
                         f"({project_dir}/{rel}), not to {target.dir}/; did you mean "
                         f"'./repo/{target.dir}/{rel}'?")
    return hints


def _commit_notices(project_dir: Path, sha: str, target: GitTarget) -> None:
    """Lines a deploy or stage tells about commit `sha` before it goes on: a
    NOTE for a project.env in the target's folder (never read) and, for a
    nested target, the relative-path hints. A compose.yml that cannot be
    parsed gets no hints: the release checks that follow refuse it, naming
    the problem."""
    import yaml

    from boxmunge.git_target import project_env_note, show_target_blob
    repo = project_dir / "repo"
    lines = []
    note = project_env_note(repo, sha, target)
    if note:
        lines.append(note)
    if target.is_default:
        return lines
    try:
        compose = yaml.safe_load(show_target_blob(repo, sha, target.repo_rel("compose.yml")))
    except (yaml.YAMLError, GitRefError):
        return lines
    return lines + [f"WARN: {h}" for h in relative_path_hints(project_dir, compose, target)]


def print_commit_notices(project_dir: Path, sha: str, target: GitTarget) -> None:
    """Print the commit's notices. Advice only: when they cannot be read,
    one line says so and the deploy or stage goes on (its own checks refuse
    anything that matters)."""
    try:
        lines = _commit_notices(project_dir, sha, target)
    except (GitRefError, OSError) as e:
        print(f"  NOTE: notices about the commit's project.env and relative paths were "
              f"skipped: {e}")
        return
    for line in lines:
        print(f"  {line}")
