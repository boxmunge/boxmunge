# SPDX-License-Identifier: Apache-2.0
"""Grandfather at install: the digests a box already runs become its approvals.

A box upgraded to 0.12 runs images no ledger records. install.sh runs
`_supply-chain-grandfather` (as root, with this release's code) after the
package install and before the Caddy seed and any restart: for each running
container of a registry service (Caddy's stack, and every deployed or
damaged project's production) with no ledger entry, it records the digest
the running image carries for its repository (refs.repo_digest_for) as
approved, `how=grandfather`. Nothing is pulled, probed or restarted, so
nothing is frozen and nothing moves: the box keeps running what it ran,
and the Caddy seed then finds Caddy's digest approved and keeps it.

- A container created from a reference that writes a digest runs that
  digest by the compose file's choice: it is recorded `how=compose`, as a
  deploy records it. Caddy's compose.yml names a tag, so a Caddy created
  from a digest runs the override (the release floor, on a fresh install):
  the seed approves it, and grandfathering leaves Caddy alone.
- A running image with no registry digest for its repository (a `docker
  load`, a build tagged with a registry name), or with several and nothing
  to choose between them, is recorded `approved: null` with its image ID:
  "not yet identified", until that night's container-update identifies it.
- Replicas of a service running different images are not recorded at all
  (the ledger holds one image per service); they are reported, as is a
  service whose container names a reference that cannot be parsed, or the
  name Compose gives a build it was not told to name (`<project>-<service>`,
  from before the platform named its builds): no registry serves that.
- Build services and autofix-patched images run platform names
  (`boxmunge.invalid/...`), which no registry serves: they are not
  registry containers, and their bases are the release path's to record.

It is idempotent: an existing entry is never touched (a deploy's approval,
an earlier grandfathering), and a target with nothing to add is not
written. A project's ledger is changed under its project lock (taken
without waiting) and then the ledger lock, the order every ledger writer
keeps; Caddy has no project lock. A target that cannot be read or locked
fails alone: the others are still recorded, and GrandfatherFailed names
each failure after all have run.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING

from boxmunge import docker_containers
from boxmunge.compose_images import is_platform_image
from boxmunge.docker_run import DockerError, run as docker_run
from boxmunge.fileutil import LockError, project_lock
from boxmunge.paths import InvalidProjectName
from boxmunge.project_inventory import project_dir_names
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import Entry, Ledger, approve, observe, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref, repo_digest_for
from boxmunge.supply_chain.timestamps import utc_aware

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

CADDY = "caddy"


class GrandfatherFailed(Exception):
    """Some targets could not be grandfathered. `failures`: target -> why;
    `unidentified`: what the others left not yet identified."""

    def __init__(self, failures: Mapping[str, str],
                 unidentified: Mapping[str, list[str]]) -> None:
        self.failures = dict(failures)
        self.unidentified = dict(unidentified)
        super().__init__("; ".join(f"{t}: {why}" for t, why in sorted(self.failures.items())))


@dataclass(frozen=True)
class _Running:
    """A service's running containers: the reference they were created
    from (`ref`), and the image they run."""
    ref: str
    image_id: str
    repo_digests: tuple[str, ...]


def created_from(names: Iterable[str]) -> dict[str, str]:
    """{container name: the image reference it was created from}. Raises
    DockerError when Docker cannot be asked."""
    names = sorted(names)
    if not names:
        return {}
    out = docker_run(["docker", "container", "inspect", "--format",
                      "{{.Name}}\t{{.Config.Image}}", *names], capture=True).stdout
    refs: dict[str, str] = {}
    for line in out.splitlines():
        name, sep, ref = line.partition("\t")
        if not sep or not ref:
            raise DockerError(f"docker container inspect printed {line!r}, not "
                              f"<name><TAB><image>")
        refs[name.lstrip("/")] = ref
    missing = [n for n in names if n not in refs]
    if missing:
        raise DockerError(f"docker container inspect did not describe {', '.join(missing)}")
    return refs


def grandfather(paths: BoxPaths, now: datetime) -> dict[str, list[str]]:
    """Record what each target runs, for every service its ledger lacks.
    Returns target -> the services left not yet identified (targets with
    none are absent). Raises GrandfatherFailed, after every target has
    run, naming each that failed."""
    utc_aware(now, "now")
    unidentified: dict[str, list[str]] = {}
    failures: dict[str, str] = {}
    for target in [CADDY, *project_dir_names(paths)]:
        try:
            left = _target(paths, target, now)
        except (DockerError, StateError, LockError, InvalidProjectName, OSError) as e:
            failures[target] = str(e)
            continue
        if left:
            unidentified[target] = left
    if failures:
        raise GrandfatherFailed(failures, unidentified)
    return unidentified


def _target(paths: BoxPaths, target: str, now: datetime) -> list[str]:
    if target == CADDY:
        return _record(paths, target, now)
    with project_lock(target, paths):
        return _record(paths, target, now)


class _Unchanged(Exception):
    """Nothing to add: the ledger is left as it is, unwritten."""


def _record(paths: BoxPaths, target: str, now: datetime) -> list[str]:
    running, unrecorded = _running(target)
    left = set(unrecorded)

    def change(ledger: Ledger) -> Ledger:
        added = {service: _entry(r, now) for service, r in sorted(running.items())
                 if service not in ledger.services}
        services = {**ledger.services, **added}
        left.update(s for s in running if services[s].approved is None)
        left.difference_update(s for s in unrecorded
                               if s in services and services[s].approved is not None)
        if not added:
            raise _Unchanged
        return replace(ledger, services=services)

    try:
        update_ledger(paths, target, change)
    except _Unchanged:
        pass
    return sorted(left)


def _running(target: str) -> tuple[dict[str, _Running], list[str]]:
    """({service: what its running containers run}, services that cannot be
    recorded) for the target's registry services."""
    by_service: dict[str, list[docker_containers.ProjectContainer]] = {}
    for c in docker_containers.project_containers(target):
        if c.running and not c.oneoff:
            by_service.setdefault(c.service, []).append(c)
    refs = created_from(c.name for cs in by_service.values() for c in cs)
    running: dict[str, _Running] = {}
    unrecorded: list[str] = []
    for service, containers in sorted(by_service.items()):
        created = {refs[c.name] for c in containers}
        if any(is_platform_image(ref) for ref in created):
            continue
        ids = {c.image_id for c in containers}
        if len(created) != 1 or len(ids) != 1:
            unrecorded.append(service)
            continue
        (ref,) = created
        if not _registry_ref(target, service, ref):
            unrecorded.append(service)
            continue
        if target == CADDY and parse_image_ref(ref).digest is not None:
            continue
        running[service] = _Running(ref, containers[0].image_id, containers[0].repo_digests)
    return running, unrecorded


def _registry_ref(target: str, service: str, ref: str) -> bool:
    """Whether `ref` can name a registry image: it parses, and it is not the
    name Compose gives a build it was not told to name."""
    try:
        name = parse_image_ref(ref)
    except ValueError:
        return False
    bare = ref.split("@", 1)[0].split(":", 1)[0]
    return bool(name.repository) and bare not in (f"{target}-{service}", f"{target}_{service}")


def _entry(r: _Running, now: datetime) -> Entry:
    name = parse_image_ref(r.ref)
    entry = Entry(ref=r.ref, repository=name.repository, approved=None, image_id=r.image_id,
                  seen=(), last_failed=None, verified=None)
    if name.digest is not None:
        return approve(observe(entry, name.digest, now), name.digest, "compose", now,
                       r.image_id)
    try:
        digest = repo_digest_for(name.repository, r.repo_digests)
    except ValueError:
        digest = None
    if digest is None:
        return entry
    return approve(observe(entry, digest, now), digest, "grandfather", now, r.image_id)
