# SPDX-License-Identifier: Apache-2.0
"""The digests a release runs, resolved before its build and approved at its switch.

A deploy, stage, promote or rollback runs the images its release names at
once: the cooldown holds only unattended changes (container-update, the
base rebuild, autofix's catch-up). So the release path resolves the digest
of every image it will run, renders them into the overlay, and the switch
records them in the ledger as approved (`how=deploy` or `promote`).

- A registry service whose compose.yml writes a digest runs that digest
  (`how=compose`). Any other runs the digest its local image records for
  its repository after the release's pull (`--policy missing`: a redeploy
  never fetches a moved tag). A local image with no digest for its
  repository (a `docker load`, a build tagged with a registry name) cannot
  be identified, so the release is refused, naming `docker pull`.
- A build service's registry bases (supply_chain.build_bases) are resolved
  before its build: by the registry probe in a pulling build; from the
  local image store with --no-pull or `build: {pull: false}` (and by the
  probe when the store lacks the base, as BuildKit would ask the registry
  then). The overlay pins each as a BuildKit named context, so the build
  runs on exactly the base the ledger records. A base the box cannot pin
  (an ARG with no value, a remote context, a local base with no registry
  digest) is `unresolved_bases`: the deploy warns, and the build resolves
  that base itself (with --pull in a pulling build).
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.compose_build import local_dockerfile
from boxmunge.compose_images import is_platform_image, read_dockerfile
from boxmunge import docker_containers
from boxmunge.docker_run import DockerError
from boxmunge.release_target import DeployRefused
from boxmunge.supply_chain.build_bases import dockerfile_bases
from boxmunge.supply_chain.ledger import (
    Approval, Entry, How, Ledger, approve, update_ledger,
)
from boxmunge.supply_chain.refs import ImageName, parse_image_ref, repo_digest_for
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths
    from boxmunge.release_target import ReleaseTarget

Probe = Callable[[str], str]


@dataclass(frozen=True)
class ReleaseDigests:
    """What a release runs. `images`: registry service -> (repository,
    digest); `bases`: every build service -> {FROM ref -> (repository,
    digest)} (empty when none of its bases could be pinned). `refs` and
    `image_ids` give each registry service its compose ref and local image
    ID; `written` holds (service, None) for a digest compose.yml writes and
    (service, FROM ref) for one a Dockerfile writes."""

    images: Mapping[str, tuple[str, str]]
    bases: Mapping[str, Mapping[str, tuple[str, str]]]
    refs: Mapping[str, str] = field(default_factory=dict)
    image_ids: Mapping[str, str] = field(default_factory=dict)
    written: frozenset[tuple[str, str | None]] = frozenset()
    unresolved_bases: tuple[str, ...] = ()
    # Build services with a base the overlay does not pin.
    unpinned_builds: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if set(self.refs) != set(self.images) or set(self.image_ids) != set(self.images):
            raise ValueError("every resolved image needs its ref and image ID")

    def overlay(self) -> dict[str, Any]:
        """The `digests` and `bases` keyword arguments of the overlay render
        (compose.render_compose_override)."""
        return {"digests": {s: f"{r}@{d}" for s, (r, d) in self.images.items()},
                "bases": {s: {ref: f"{r}@{d}" for ref, (r, d) in refs.items()}
                          for s, refs in self.bases.items() if refs}}


def resolve_release_digests(target: ReleaseTarget, services: dict[str, dict], *, pull: bool,
                            ledger: Ledger, rerun: str,
                            local_builds: frozenset[str] = frozenset(),
                            decided: Mapping[str, str] | None = None,
                            probe: Probe = probe_digest) -> ReleaseDigests:
    """The digests of the release's `services` (its resolved model), after
    its registry images are pulled and before its build. `pull`: a pulling
    build, whose bases are probed except for `local_builds` (compose
    `build: {pull: false}`). `ledger`: the project's, whose approved digest
    decides between several an image records. `decided`: {service: the
    ref its image is read from} for an image pulled again under a candidate
    name. `rerun`: the command that runs this again. Raises DeployRefused
    for an image or base that cannot be identified, DockerError when
    Docker or the registry cannot be asked."""
    release = target.compose.project_directory or target.compose.cwd
    images: dict[str, tuple[str, str]] = {}
    refs: dict[str, str] = {}
    ids: dict[str, str] = {}
    written: set[tuple[str, str | None]] = set()
    bases: dict[str, dict[str, tuple[str, str]]] = {}
    unresolved: list[str] = []
    unpinned: set[str] = set()
    probed: dict[str, str] = {}
    problems: list[str] = []
    for service, svc in sorted(services.items()):
        if svc.get("build") is not None:
            before = len(unresolved)
            bases[service] = _bases(service, svc["build"], release, pulling=pull
                                    and service not in local_builds, probe=probe,
                                    probed=probed, written=written, unresolved=unresolved)
            if len(unresolved) > before:
                unpinned.add(service)
            continue
        image = svc.get("image")
        if not isinstance(image, str) or not image or is_platform_image(image):
            continue
        try:
            repository, digest, image_id = _image(
                service, image, (decided or {}).get(service, image), ledger, rerun)
        except DeployRefused as e:
            problems += e.problems
            continue
        images[service], refs[service], ids[service] = (repository, digest), image, image_id
        if parse_image_ref(image).digest is not None:
            written.add((service, None))
    if problems:
        raise DeployRefused(problems)
    return ReleaseDigests(images, bases, refs, ids, frozenset(written), tuple(unresolved),
                          frozenset(unpinned))


def _parsed(service: str, what: str, ref: str) -> ImageName:
    try:
        return parse_image_ref(ref)
    except ValueError as e:
        raise DeployRefused([f"service {service}: {what}: {e}"]) from e


def _image(service: str, image: str, read_from: str, ledger: Ledger,
           rerun: str) -> tuple[str, str, str]:
    """(repository, digest, image ID) a registry service runs."""
    name = _parsed(service, "image", image)
    local = docker_containers.local_image(read_from)
    if local is None:
        raise DockerError(f"service {service}: {read_from} is not in the local image store "
                          f"after the pull")
    if name.digest is not None:
        return name.repository, name.digest, local.image_id
    entry = ledger.services.get(service)
    approved = (entry.approved.digest if entry is not None and entry.approved is not None
                and entry.repository == name.repository else None)
    try:
        digest = repo_digest_for(name.repository, local.repo_digests, approved=approved)
    except ValueError as e:
        raise DeployRefused([f"service {service}: {e}. Run `docker pull {image}`, then "
                             f"`{rerun}`"]) from e
    if digest is None:
        raise DeployRefused([
            f"service {service}: the local image {image} has no registry digest for "
            f"{name.repository} (it was loaded or built on this box under that name), so "
            f"the box cannot say which image it would run. Run `docker pull {image}`, "
            f"then `{rerun}`"])
    return name.repository, digest, local.image_id


def _dockerfile_text(service: str, build: Any, release: Path) -> tuple[str | None, str]:
    """(the Dockerfile's text, "") or (None, why its bases are not tracked)."""
    build = {"context": build} if isinstance(build, str) else build
    if not isinstance(build, dict):
        raise DeployRefused([f"service {service}: build must be a path or a mapping"])
    inline = build.get("dockerfile_inline")
    if inline is not None:
        return str(inline), ""
    path = local_dockerfile(build, release, (release,))
    if path is None:
        return None, "its Dockerfile is not on this box (a remote build context)"
    text, problem = read_dockerfile(f"service {service}:", path)
    if problem is not None:
        raise DeployRefused([problem])
    if text is None:
        return None, f"its Dockerfile {path} is missing"
    return text, ""


def _bases(service: str, build: Any, release: Path, *, pulling: bool, probe: Probe,
           probed: dict[str, str], written: set[tuple[str, str | None]],
           unresolved: list[str]) -> dict[str, tuple[str, str]]:
    text, why = _dockerfile_text(service, build, release)
    if text is None:
        unresolved.append(f"service {service}: {why}, so its bases are not tracked")
        return {}
    args = build.get("args") if isinstance(build, dict) else None
    try:
        lines = dockerfile_bases(text, args if isinstance(args, dict) else {})
    except ValueError as e:
        raise DeployRefused([f"service {service}: its Dockerfile: {e}"]) from e
    found: dict[str, tuple[str, str]] = {}
    for line in lines:
        if line.ref is None:
            unresolved.append(f"service {service}: FROM {line.raw} is not tracked: "
                              f"{line.why}")
            continue
        name = _parsed(service, f"FROM {line.raw}", line.ref)
        if name.digest is not None:
            found[line.ref] = (name.repository, name.digest)
            written.add((service, line.ref))
            continue
        if pulling:
            digest = _probe(service, line.ref, probe, probed)
        else:
            digest = _local_base(service, line.ref, name, probe, probed)
        if digest is None:
            unresolved.append(f"service {service}: FROM {line.ref} is not tracked: the local "
                              f"image has no registry digest for {name.repository} (built or "
                              f"loaded on this box)")
            continue
        found[line.ref] = (name.repository, digest)
    return found


def _local_base(service: str, ref: str, name: ImageName, probe: Probe,
                probed: dict[str, str]) -> str | None:
    """The digest the local image store records for base `ref`, or None
    when its image records none for its repository. A base the store lacks
    is probed: the build asks the registry for it then."""
    local = docker_containers.local_image(ref)
    if local is None:
        return _probe(service, ref, probe, probed, pulling=False)
    try:
        return repo_digest_for(name.repository, local.repo_digests)
    except ValueError as e:
        raise DeployRefused([f"service {service}: base {ref}: {e}"]) from e


_PULLING_ADVICE = ("If the registry is only unreachable for now, run the command again with "
                   "--no-pull: it builds on the base images in this box's local image store "
                   "(`docker image ls`). For a base image only this box has, set compose "
                   "`build: {pull: false}` on that service.")


def _probe(service: str, ref: str, probe: Probe, probed: dict[str, str], *,
           pulling: bool = True) -> str:
    """The digest the registry serves for base `ref` now. Raises DockerError
    naming what to do when the registry cannot say."""
    if ref not in probed:
        try:
            probed[ref] = probe(ref)
        except ProbeError as e:
            advice = _PULLING_ADVICE if pulling else (
                f"The base is not in this box's local image store either: run "
                f"`docker pull {ref}` once the registry answers, then the command again.")
            raise DockerError(
                f"The base image {ref} of service {service} could not be read from its "
                f"registry (unreachable, rate-limited, credentials refused, or no such "
                f"image), so nothing was built or started: {e}\n{advice}") from e
    return probed[ref]


def record_release(paths: BoxPaths, project: str, rd: ReleaseDigests, how: How,
                   now: datetime) -> None:
    """Approve what the release runs (`how`; a digest compose.yml or a
    Dockerfile writes is `compose`), in the project's ledger, which then
    holds the release's services and bases only. A digest already approved
    keeps its approval time (the cooldown's candidates are dated from it);
    an entry whose ref or repository changed starts afresh."""
    def change(ledger: Ledger) -> Ledger:
        services = {
            service: _approved(ledger.services.get(service), rd.refs[service], repository,
                               digest, "compose" if (service, None) in rd.written else how,
                               now, rd.image_ids[service])
            for service, (repository, digest) in rd.images.items()}
        bases = {
            service: {ref: _approved(ledger.bases.get(service, {}).get(ref), ref, repository,
                                     digest, "compose" if (service, ref) in rd.written
                                     else how, now, None)
                      for ref, (repository, digest) in refs.items()}
            for service, refs in rd.bases.items()}
        return Ledger(project, services, bases)
    update_ledger(paths, project, change)


def _approved(entry: Entry | None, ref: str, repository: str, digest: str, how: How,
              now: datetime, image_id: str | None) -> Entry:
    if entry is None or entry.ref != ref or entry.repository != repository:
        entry = Entry(ref, repository, None, None, (), None, None)
    if entry.approved is not None and entry.approved.digest == digest:
        return replace(entry, approved=Approval(digest, how, entry.approved.at),
                       image_id=image_id)
    return approve(entry, digest, how, now, image_id)
