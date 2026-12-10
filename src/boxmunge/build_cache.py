# SPDX-License-Identifier: Apache-2.0
"""Each project's build cache: the Docker volume its build worker mounts
(project_builder), and the one rule that tells a build cache from data.

From 0.12.8 the cache is `boxmunge-build-<project>.cache`, labelled
`boxmunge.build-cache=<uid>:<gid>:<remapped|host-<step block>>`: the ids it was made for
and whether the daemon remapped them. Releases before 0.12.8 kept it in a
volume named like the worker, `boxmunge-build-<project>`, which Docker made
from the worker's mount, so it has no labels at all. Project names hold no
'.', and a Compose volume is `<project>_<key>` and carries Compose's labels,
so neither name can be a project's own volume.

A cache is recognised by its name and labels, never only by a worker that
mounts it: workers are stopped between builds, and a pruned worker leaves its
cache behind. A build cache is never data to keep: the user-namespace
migration and its rollback leave it out, and the next build makes a new one.
"""
from __future__ import annotations

import json
from typing import Any

from boxmunge.docker_run import DockerError, run
from boxmunge.paths import InvalidProjectName, validate_storage_project_name

CACHE_LABEL = "boxmunge.build-cache"
# Marks the one-shot container that gives a new cache volume's root to its
# worker (project_builder), valued with the cache's name.
CHOWN_LABEL = "boxmunge.build-cache-chown"
_PREFIX = "boxmunge-build-"
_SUFFIX = ".cache"
_NOT_FOUND = ("no such volume", "not found")


def _compose_project_label() -> str:
    # Late: boxmunge.docker imports the builder, which imports this module.
    from boxmunge.docker import COMPOSE_PROJECT_LABEL
    return COMPOSE_PROJECT_LABEL


def cache_name(project: str) -> str:
    """The project's build cache volume."""
    validate_storage_project_name(project)
    return f"{_PREFIX}{project}{_SUFFIX}"


def legacy_cache_name(project: str) -> str:
    """Where a release before 0.12.8 kept the project's cache (the worker's name)."""
    validate_storage_project_name(project)
    return f"{_PREFIX}{project}"


def owner_value(ids: tuple[int, int, int], remapped: bool) -> str:
    """The CACHE_LABEL value of a cache made for these ids on this daemon:
    uid, gid, and `remapped`, or `host-<start of the build steps' block>`."""
    return f"{ids[0]}:{ids[1]}:{'remapped' if remapped else f'host-{ids[2]}'}"


def is_cache_chown(doc: dict[str, Any]) -> bool:
    """Whether a `docker container inspect` document is a cache's one-shot
    (CHOWN_LABEL), which a daemon crash can leave behind: never project data."""
    labels = (doc.get("Config") or {}).get("Labels") or {}
    return CHOWN_LABEL in labels and _compose_project_label() not in labels


def _project_of(name: str, suffix: str) -> bool:
    if not (name.startswith(_PREFIX) and name.endswith(suffix)):
        return False
    try:
        validate_storage_project_name(name[len(_PREFIX):len(name) - len(suffix)])
    except InvalidProjectName:
        return False
    return True


def is_worker_cache(doc: dict[str, Any]) -> bool:
    """Whether a `docker volume inspect` document is a project's build cache,
    this release's or an earlier one's, whether its worker exists or not."""
    name, labels = str(doc.get("Name", "")), doc.get("Labels") or {}
    if doc.get("Driver") != "local":
        return False
    if _project_of(name, _SUFFIX):
        return CACHE_LABEL in labels and _compose_project_label() not in labels
    return _project_of(name, "") and not labels


def worker_caches() -> list[str]:
    """Every build cache volume the daemon holds (is_worker_cache), sorted."""
    names = run(["docker", "volume", "ls", "-q", "--filter", f"name={_PREFIX}"],
                capture=True).stdout.split()
    docs = json.loads(run(["docker", "volume", "inspect", *names], capture=True).stdout) if names else []
    return sorted(d["Name"] for d in docs if is_worker_cache(d))


def missing(stderr: str | None) -> bool:
    return any(word in (stderr or "").lower() for word in _NOT_FOUND)


def remove_cache(name: str) -> bool:
    """Remove a cache volume; False if there was none. Raises DockerError otherwise."""
    result = run(["docker", "volume", "rm", "--", name], capture=True, check=False)
    if not result.returncode:
        return True
    if missing(result.stderr):
        return False
    raise DockerError(f"Cannot remove build cache volume {name}: {result.stderr.strip()}. "
                      f"Remove it with docker volume rm {name} and retry.")
