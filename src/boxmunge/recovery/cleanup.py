# SPDX-License-Identifier: Apache-2.0
"""Removing what a rehearsal made.

Each run has a directory, made before anything else and removed last, and
labels every container, network and volume with that directory's name. So a
directory is the note of work left to do. Docker may still finish making
something it was asked for before a run was cut, after that run was cleared:
such a stray carries the label of a run that has no directory, and goes too.

That label is not enough, for a release may write any label it likes on its
own services. What goes must also belong to the Compose project the label's
run would have made, `<project>-rehearsal`. Compose writes that one itself,
over whatever a file or an image says. A registered project of that name is
left alone.
"""
from __future__ import annotations

import json
import os
import re
import secrets
from collections.abc import Iterator
from pathlib import Path

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.docker_run import run
from boxmunge.fileutil import DISCARDED, discard_dir
from boxmunge.fs_nofollow import chmod_nofollow, mkdir_p_deploy
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import is_registered
from boxmunge.recovery import SUFFIX

LABEL = "boxmunge.rehearsal"
_RUN = re.compile(r"[0-9a-f]{16}")
_RUN_LABEL = re.compile(r"[a-z0-9-]+/[0-9a-f]{16}")   # what label() writes
# What a run makes, in the order it is removed: listing, name, removal.
_KINDS = ((["ps", "--all"], "ID", ["rm", "--force", "--volumes"]),
          (["network", "ls"], "ID", ["network", "rm"]),
          (["volume", "ls"], "Name", ["volume", "rm"]))


def new_run(paths: BoxPaths, project: str) -> Path:
    """The new run's directory: <project>/<random id>. Others may pass
    through it (a remapped daemon opens the files it mounts as another
    user), not list it."""
    directory = paths.rehearsal_runs / project / secrets.token_hex(8)
    mkdir_p_deploy(directory)
    chmod_nofollow(directory, 0o711)   # whatever the umask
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
        only = ["--filter", f"label={LABEL}={label(directory)}",
                "--filter", f"label={COMPOSE_PROJECT_LABEL}={directory.parent.name}{SUFFIX}"]
        for listing, _name, removal in _KINDS:
            names = run(["docker", *listing, "--quiet", *only], capture=True).stdout.split()
            if names:
                run(["docker", *removal, *names], capture=True)
    discard_dir(directory)


def strays(paths: BoxPaths) -> list[tuple[list[str], str, str]]:
    """What a run that has no directory made: (removal, name, label) of
    each. Raises DockerError."""
    found = []
    for listing, name, removal in _KINDS:
        # As JSON, so that a label holding a tab or a new line stays one field.
        shown = "\t".join((f"{{{{.{name}}}}}", f'{{{{json (.Label "{LABEL}")}}}}',
                           f'{{{{json (.Label "{COMPOSE_PROJECT_LABEL}")}}}}'))
        out = run(["docker", *listing, "--filter", f"label={LABEL}", "--format", shown],
                  capture=True).stdout
        for entry in out.splitlines():
            what, *labels = entry.split("\t")
            of_run, compose_project = map(json.loads, labels)
            if _RUN_LABEL.fullmatch(of_run) \
                    and compose_project == of_run.partition("/")[0] + SUFFIX \
                    and not os.path.lexists(paths.rehearsal_runs / of_run) \
                    and not is_registered(compose_project, paths):
                found.append((removal, what, of_run))
    return found


def sweep(paths: BoxPaths) -> list[str]:
    """Clear every run left behind, and what strayed from one; the runs
    cleared. The caller holds the run lock, so none of them is still going."""
    cleared = []
    for directory in left_over(paths):
        clear(directory)
        cleared.append(label(directory))
    for removal, what, of_run in strays(paths):
        run(["docker", *removal, what], capture=True)
        cleared.append(of_run)
    return sorted(set(cleared))
