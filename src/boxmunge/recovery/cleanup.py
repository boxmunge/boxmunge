# SPDX-License-Identifier: Apache-2.0
"""Removing what a rehearsal made.

Each run has a directory, made before anything else and removed last, and
labels every container, network and volume with that directory's name. So a
directory is the note of work left to do, and the only names ever removed
are those labelled with a run whose directory exists: a project called
`something-rehearsal`, or a label an app gives its own container, is never
looked at by name.
"""
from __future__ import annotations

import os
import re
import secrets
from collections.abc import Iterator
from pathlib import Path

from boxmunge.docker_run import run
from boxmunge.fileutil import DISCARDED, discard_dir
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.paths import BoxPaths

LABEL = "boxmunge.rehearsal"
_RUN = re.compile(r"[0-9a-f]{16}")


def new_run(paths: BoxPaths, project: str) -> Path:
    """The new run's directory: <project>/<random id>. Others may pass
    through it (a remapped daemon opens the files it mounts as another
    user), not list it."""
    parent = paths.rehearsal_runs / project
    mkdir_p_deploy(parent)
    directory = parent / secrets.token_hex(8)
    directory.mkdir()
    os.chmod(directory, 0o711)   # whatever the umask
    return directory


def label(directory: Path) -> str:
    return f"{directory.parent.name}/{directory.name}"


def left_over(paths: BoxPaths) -> list[Path]:
    """The directories of runs not yet cleared."""
    return [run_dir for project in _dirs(paths.rehearsal_runs) for run_dir in _dirs(project)
            if _RUN.fullmatch(run_dir.name.removesuffix(DISCARDED))]


def _dirs(path: Path) -> Iterator[Path]:
    try:
        with os.scandir(path) as entries:
            found = sorted(e.path for e in entries if e.is_dir(follow_symlinks=False))
    except FileNotFoundError:
        return
    yield from map(Path, found)


def clear(directory: Path) -> None:
    """Remove the run's containers, networks and volumes, then its directory.
    Raises DockerError or OSError, leaving the directory, so the next sweep
    tries again. The caller holds the run lock."""
    if not directory.name.endswith(DISCARDED):   # that name: Docker's part was done
        only = ["--filter", f"label={LABEL}={label(directory)}"]
        for kind, listing, removal in (
            ("container", ["ps", "--all", "--quiet"], ["rm", "--force", "--volumes"]),
            ("network", ["network", "ls", "--quiet"], ["network", "rm"]),
            ("volume", ["volume", "ls", "--quiet"], ["volume", "rm"]),
        ):
            names = run(["docker", *listing, *only], capture=True).stdout.split()
            if names:
                run(["docker", *removal, *names], capture=True)
    discard_dir(directory)


def sweep(paths: BoxPaths) -> list[str]:
    """Clear every run left behind; what was cleared. The caller holds the
    run lock, so none of them is still going."""
    cleared = []
    for directory in left_over(paths):
        clear(directory)
        cleared.append(label(directory))
    return cleared
