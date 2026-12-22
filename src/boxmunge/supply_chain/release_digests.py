# SPDX-License-Identifier: Apache-2.0
"""The digests a release runs, resolved before its build and approved at its switch.

A deploy, stage, promote or rollback runs the images its release names at
once: the cooldown holds only unattended changes (container-update, the
base rebuild, autofix's catch-up). So the release path resolves the digest
of every image it will run, renders them into the overlay, and the switch
records them in the ledger as approved (`how=deploy` or `promote`).

- A registry service whose compose.yml writes a digest runs that digest
  (`how=compose`). One whose compose ref and repository are the ledger
  entry's keeps running its approved digest when the local image store
  has `<repository>@<approved digest>`: the nightly container update
  pulls by digest and never moves the tag, so the tag can name an older
  image than the one approved, and a redeploy must not undo the update.
  The approved digest is the box's own record, so nothing is probed. Any
  other runs the digest its tag's local image records for its repository
  after the release's pull (`--policy missing`: a redeploy never fetches
  a moved tag); on the containerd image store, only once the registry
  probe confirms it serves that digest (supply_chain.identity), as that
  store records a local index digest for a loaded or built image too.
  Each registry service gets a Note saying which. A promote or rollback
  that runs its recorded digests (commands.deploy_images._run_recorded)
  resolves nothing here. A local image with no digest for its
  repository (a `docker load`, a build tagged with a registry name) cannot
  be identified, so the release is refused, naming `docker pull`.
- A build service's registry bases (supply_chain.build_bases: its FROM
  refs, the images its COPY/ADD --from and RUN --mount from name, and its
  BuildKit frontend) are resolved before its build by the registry probe,
  and the overlay pins each, a FROM or --from image as a BuildKit named
  context, the frontend as build.args BUILDKIT_SYNTAX at its digest, so
  the build runs on exactly the images the ledger records. The frontend is
  always probed (BuildKit resolves it from its registry on every build),
  never taken from the local image store. With --no-pull or `build: {pull: false}`, a base the local image
  store has is built from the store, as before: a named context would make
  BuildKit fetch it from its registry (which --no-pull is for doing
  without, and which a local-only base is not in), so it is not tracked. A
  base the store lacks is probed: the build would ask its registry anyway.
  A base the box cannot pin (that, an ARG with no value, a remote context)
  is in `unresolved_bases`: the deploy warns, and the build resolves that
  base itself (with --pull in a pulling build).

A nightly rebuild (supply_chain.rebuild, commands/rebuild_bases) runs this
same path inside rebuilding_on, as a build that does not pull: each tracked
base is then the digest the rebuild builds on (a moved base at the digest
the gate passed, every other at its approved digest), pinned as a named
context, never the registry's newest. An untracked base is never resolved
unattended: one the local image store has is built from the store, as its
release was; one it lacks, or one the box cannot check (an ARG with no
value, a remote Dockerfile, a context that names a registry or URL)
refuses the release. So does an untracked frontend, wherever it is.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.compose_build import local_dockerfile
from boxmunge.compose_images import is_platform_image, read_dockerfile
from boxmunge import docker_containers
from boxmunge.docker_run import DockerError
from boxmunge.release_target import DeployRefused
from boxmunge.supply_chain.build_bases import dockerfile_bases, runtime_base_refs
from boxmunge.supply_chain.ledger import (
    Approval, Entry, How, Ledger, Untracked, approve, update_ledger,
)
from boxmunge.supply_chain.identity import Unconfirmed, registry_identified
from boxmunge.supply_chain.image_ids import log_refresh
from boxmunge.supply_chain.refs import (
    ImageName, base_label, frontend_key, parse_image_ref, recorded_digests,
)
from boxmunge.supply_chain.registry_probe import ProbeError, probe_digest

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths
    from boxmunge.release_target import ReleaseTarget

Probe = Callable[[str], str]

# For the length of one rebuild: {FROM ref: digest} it builds on.
_REBUILD: ContextVar[Mapping[str, str] | None] = ContextVar("rebuild_bases", default=None)


@contextmanager
def rebuilding_on(bases: Mapping[str, str]) -> Iterator[None]:
    """For one rebuild of the installed release (a build that does not
    pull): each tracked base is built on its digest in `bases` ({bases key:
    digest}: a FROM or --from ref, or refs.frontend_key); an untracked base
    only from the local image store, an untracked frontend never (module
    docstring)."""
    token = _REBUILD.set(dict(bases))
    try:
        yield
    finally:
        _REBUILD.reset(token)


@dataclass(frozen=True)
class Note:
    """How a registry service's digest was chosen, for the release's
    output. `kept`: it runs its approved digest, not what its tag names;
    `warning`: an approved digest the release could not keep."""
    service: str
    text: str
    kept: bool = False
    warning: bool = False


@dataclass(frozen=True)
class ReleaseDigests:
    """What a release runs. `images`: registry service -> (repository,
    digest); `bases`: every build service -> {FROM ref -> (repository,
    digest)} it records. `refs` and `image_ids` give each registry service
    its compose ref and local image ID; `written` holds (service, None) for
    a digest compose.yml writes and (service, FROM ref) for one a
    Dockerfile or the build's own named context writes (`compose`).
    `untracked`: every build service -> the bases it does not pin.
    `unpinned`: (service, FROM ref) recorded but not rendered as a named
    context (the build takes it from the local image store, or from its
    own additional context). `local`: (service, FROM ref) untracked only
    because the build takes it from the local image store: its ledger
    entry is kept. `notes`: one Note per registry service whose digest is
    not written in compose.yml, set by resolution only; a kept digest is
    in `images` like any other."""

    images: Mapping[str, tuple[str, str]]
    bases: Mapping[str, Mapping[str, tuple[str, str]]]
    refs: Mapping[str, str] = field(default_factory=dict)
    # Local store metadata, not release identity: migrations can change these IDs.
    image_ids: Mapping[str, str] = field(default_factory=dict, compare=False)
    written: frozenset[tuple[str, str | None]] = frozenset()
    untracked: Mapping[str, tuple[Untracked, ...]] = field(default_factory=dict)
    unpinned: frozenset[tuple[str, str]] = frozenset()
    local: frozenset[tuple[str, str]] = frozenset()
    # How each digest was chosen, for the release's output: not what it
    # runs, so a record (release_record) neither keeps nor compares it.
    notes: tuple[Note, ...] = field(default=(), compare=False)
    # Per build service, the `bases` keys whose files reach its running
    # image (runtime_bases); None when not worked out (a parsed record). A
    # service missing from it has no known runtime base.
    runtime: Mapping[str, frozenset[str]] | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if set(self.refs) != set(self.images) or set(self.image_ids) != set(self.images):
            raise ValueError("every resolved image needs its ref and image ID")
        if not {n.service for n in self.notes} <= set(self.images):
            raise ValueError("a note must be of a resolved image")

    @property
    def kept_refs(self) -> dict[str, str]:
        """{service: `repository@digest`} of each service that keeps its
        approved digest: the image its user is decided from, as its tag
        can name another."""
        return {n.service: "@".join(self.images[n.service])
                for n in self.notes if n.kept}

    @property
    def unresolved_bases(self) -> tuple[str, ...]:
        """One line per untracked base, for the deploy's warning."""
        return tuple(f"service {service}: {base_label(u.from_ref)} is not tracked: {u.why}"
                     for service, items in sorted(self.untracked.items()) for u in items)

    @property
    def unpinned_builds(self) -> frozenset[str]:
        """Build services with a base the overlay does not pin."""
        return frozenset(s for s, items in self.untracked.items() if items)

    def overlay(self) -> dict[str, Any]:
        """The `digests` and `bases` keyword arguments of the overlay render
        (compose.render_compose_override)."""
        bases = {s: {ref: f"{r}@{d}" for ref, (r, d) in refs.items()
                     if (s, ref) not in self.unpinned}
                 for s, refs in self.bases.items()}
        return {"digests": {s: f"{r}@{d}" for s, (r, d) in self.images.items()},
                "bases": {s: refs for s, refs in bases.items() if refs}}


@dataclass
class _Bases:
    """What resolving the release's build bases found."""
    probe: Probe
    rebuild: Mapping[str, str] | None = None
    probed: dict[str, str] = field(default_factory=dict)
    written: set[tuple[str, str | None]] = field(default_factory=set)
    untracked: dict[str, list[Untracked]] = field(default_factory=dict)
    unpinned: set[tuple[str, str]] = field(default_factory=set)
    local: set[tuple[str, str]] = field(default_factory=set)

    def not_tracked(self, service: str, from_ref: str, why: str) -> None:
        self.untracked.setdefault(service, []).append(Untracked(from_ref, why))

    def unattended(self, service: str, from_ref: str, why: str) -> None:
        """In a rebuild, refuse a base it cannot build without resolving it."""
        if self.rebuild is not None:
            raise DeployRefused([
                f"service {service}: {base_label(from_ref)} is not tracked ({why}), and a rebuild "
                f"never resolves an untracked base unattended: it builds one only from this "
                f"box's local image store, as its release was built. Nothing was built or "
                f"started"])


def resolve_release_digests(target: ReleaseTarget, services: dict[str, dict], *, pull: bool,
                            ledger: Ledger, rerun: str,
                            local_builds: frozenset[str] = frozenset(),
                            decided: Mapping[str, str] | None = None,
                            probe: Probe = probe_digest,
                            paths: BoxPaths | None = None) -> ReleaseDigests:
    """The digests of the release's `services` (its resolved model), after
    its registry images are pulled and before its build. `pull`: a pulling
    build, whose bases are probed except for `local_builds` (compose
    `build: {pull: false}`). `ledger`: the project's, whose approved digest
    decides between several an image records. `decided`: {service: the
    ref its image is read from} for an image pulled again under a candidate
    name. `rerun`: the command that runs this again. Raises DeployRefused
    for an image or base that cannot be identified, DockerError when
    Docker or the registry cannot be asked. `paths` enables operational
    logging of local image ID refreshes."""
    rebuild = _REBUILD.get()
    if rebuild is not None and pull:
        raise ValueError("a rebuild resolves its bases without pulling")
    release = target.compose.project_directory or target.compose.cwd
    images: dict[str, tuple[str, str]] = {}
    refs: dict[str, str] = {}
    ids: dict[str, str] = {}
    bases: dict[str, dict[str, tuple[str, str]]] = {}
    found = _Bases(probe, rebuild)
    problems: list[str] = []
    notes: list[Note] = []
    for service, svc in sorted(services.items()):
        if svc.get("build") is not None:
            found.untracked.setdefault(service, [])
            bases[service] = _bases(service, svc["build"], release,
                                    pulling=pull and service not in local_builds, found=found)
            continue
        image = svc.get("image")
        if not isinstance(image, str) or not image or is_platform_image(image):
            continue
        try:
            repository, digest, image_id, note = _image(
                service, image, (decided or {}).get(service, image), ledger, rerun, probe)
        except DeployRefused as e:
            problems += e.problems
            continue
        images[service], refs[service], ids[service] = (repository, digest), image, image_id
        entry = ledger.services.get(service)
        if (paths is not None and entry is not None and entry.repository == repository
                and entry.approved is not None and entry.approved.digest == digest):
            log_refresh(paths, target.project, service, digest, entry.image_id, image_id)
        if parse_image_ref(image).digest is not None:
            found.written.add((service, None))
        if note is not None:
            notes.append(note)
    if problems:
        raise DeployRefused(problems)
    return ReleaseDigests(images, bases, refs, ids, frozenset(found.written),
                          {s: tuple(items) for s, items in found.untracked.items()},
                          frozenset(found.unpinned), frozenset(found.local),
                          tuple(notes), runtime_bases(target, services))


# The deploy state's key for ReleaseDigests.runtime (commands.deploy_steps).
RUNTIME_BASES = "runtime_bases"


def runtime_bases(target: ReleaseTarget, services: dict[str, dict]) -> dict[str, frozenset[str]]:
    """{build service: the base refs whose files reach its running image}
    (build_bases.runtime_base_refs), by the keys the ledger records bases
    under. Every other recorded base is build-only: the CVE scan scans it
    and alerts, never gates. A service whose Dockerfile is not on this box,
    or whose runtime bases cannot be worked out (an ARG with no value, a
    variable in a --from, an unreadable mount, a build.target naming no
    stage), is left out: none of its bases is build-only. The stage the
    build ends at is compose's build.target when set, else the last."""
    release = target.compose.project_directory or target.compose.cwd
    out: dict[str, frozenset[str]] = {}
    for service, svc in sorted(services.items()):
        build = svc.get("build")
        if build is None:
            continue
        try:
            text, _ = dockerfile_text(service, build, release)
            if text is None:
                continue
            spec = build if isinstance(build, dict) else {}
            args, contexts = _build_inputs(spec)
            stage = spec.get("target")
            if stage is not None and not isinstance(stage, str):
                continue
            out[service] = frozenset(runtime_base_refs(text, args, contexts, stage))
        except (DeployRefused, ValueError):
            continue
    return out


def _build_inputs(spec: dict) -> tuple[dict, dict]:
    """compose's build.args and build.additional_contexts, as mappings."""
    args, contexts = spec.get("args"), spec.get("additional_contexts")
    if isinstance(contexts, list):
        contexts = dict(str(e).split("=", 1) for e in contexts if "=" in str(e))
    return (args if isinstance(args, dict) else {},
            contexts if isinstance(contexts, dict) else {})


def _parsed(service: str, what: str, ref: str) -> ImageName:
    try:
        return parse_image_ref(ref)
    except ValueError as e:
        raise DeployRefused([f"service {service}: {what}: {e}"]) from e


def _image(service: str, image: str, read_from: str, ledger: Ledger,
           rerun: str, probe: Probe) -> tuple[str, str, str, Note | None]:
    """(repository, digest, image ID, how it was chosen) a registry
    service runs; the Note is None for a digest compose.yml writes. On the
    containerd image store the registry confirms a repo digest read from
    the tag's image (supply_chain.identity): a local index digest is not
    an identity. A kept approved digest needs no confirmation."""
    name = _parsed(service, "image", image)
    local = docker_containers.local_image(read_from)
    if local is None:
        raise DockerError(f"service {service}: {read_from} is not in the local image store "
                          f"after the pull")
    if name.digest is not None:
        return name.repository, name.digest, local.image_id, None
    entry = ledger.services.get(service)
    if read_from != image:
        note = Note(service, f"resolved from {read_from}, pulled again")
    else:
        try:
            kept, note = _keep_approved(service, image, name, entry, local)
        except ValueError as e:
            raise DeployRefused([f"service {service}: {e}. Run `docker pull {image}`, then "
                                 f"`{rerun}`"]) from e
        if kept is not None:
            return name.repository, kept[0], kept[1], note
    approved = (entry.approved.digest if entry is not None and entry.approved is not None
                and entry.repository == name.repository else None)
    mismatch = ""
    try:
        digest = registry_identified(name.repository, local.repo_digests, approved=approved,
                                     known=approved, probe=probe)
    except ValueError as e:
        raise DeployRefused([f"service {service}: {e}. Run `docker pull {image}`, then "
                             f"`{rerun}`"]) from e
    except Unconfirmed as e:
        if e.failed:
            raise DeployRefused([f"service {service}: {e}. Check the network, or wait out "
                                 f"the registry's rate limit, then retry: `{rerun}`"]) from e
        digest, mismatch = None, f" ({e})"
    if digest is None:
        raise DeployRefused([
            f"service {service}: the local image {image} has no registry digest for "
            f"{name.repository} (it was loaded or built on this box under that name), so "
            f"the box cannot say which image it would run{mismatch}. Run `docker pull "
            f"{image}`, then `{rerun}`"])
    return name.repository, digest, local.image_id, note


def _keep_approved(service: str, image: str, name: ImageName, entry: Entry | None,
                   tagged: docker_containers.LocalImage,
                   ) -> tuple[tuple[str, str] | None, Note]:
    """((approved digest, its image ID), Note) when the release keeps the
    ledger's approved digest, else (None, the Note saying why it resolves
    from the tag's image `tagged`). The approved image is the box's own
    record, so nothing is probed. RepoDigests are compared parsed
    (refs.recorded_digests): Docker writes a Docker Hub image's in its
    familiar form. An approved registry digest identifies the image even
    when a store migration changed its local image ID. Raises
    DockerError when the store names an image that does not record the
    digest it was asked for, ValueError for a malformed RepoDigests entry."""
    tag = f"resolved from the tag {image}"
    if entry is None or entry.approved is None:
        return None, Note(service, f"{tag} (no approved digest yet)")
    if entry.ref != image:
        return None, Note(service, f"{tag}: its ref changed from {entry.ref}")
    if entry.repository != name.repository:
        return None, Note(service, f"{tag}: its repository changed from {entry.repository}")
    digest = entry.approved.digest
    want = f"{name.repository}@{digest}"

    if digest in recorded_digests(name.repository, tagged.repo_digests):
        return (digest, tagged.image_id), Note(service, f"keeps the approved "
                                                        f"{digest[:19]}", kept=True)
    approved = docker_containers.local_image(want)
    if approved is None:
        return None, Note(service, f"{tag}: the approved {digest[:19]} is not in the local "
                                   f"image store, so the release runs what the tag names "
                                   f"and approves it", warning=True)
    if digest not in recorded_digests(name.repository, approved.repo_digests):
        raise DockerError(f"service {service}: docker image inspect {want} names image "
                          f"{approved.image_id[:19]}, which does not record that digest")
    return (digest, approved.image_id), Note(
        service, f"keeps the approved {digest[:19]} (the tag {image} names another local "
                 f"image, {tagged.image_id[:19]}, which the release does not run)", kept=True)


def dockerfile_text(service: str, build: Any, release: Path) -> tuple[str | None, str]:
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


def _bases(service: str, build: Any, release: Path, *, pulling: bool,
           found: _Bases) -> dict[str, tuple[str, str]]:
    text, why = dockerfile_text(service, build, release)
    if text is None:
        found.unattended(service, "(all)", why)
        found.not_tracked(service, "(all)", why)
        return {}
    args, contexts = _build_inputs(build if isinstance(build, dict) else {})
    try:
        lines = dockerfile_bases(text, args, contexts)
    except ValueError as e:
        raise DeployRefused([f"service {service}: its Dockerfile: {e}"]) from e
    recorded: dict[str, tuple[str, str]] = {}
    for line in lines:
        if line.ref is None:
            key = frontend_key(line.raw) if line.frontend else line.raw
            why = line.why if line.via == "FROM" else f"{line.why} (named by {line.via})"
            found.unattended(service, key, why)
            found.not_tracked(service, key, why)
        elif line.frontend:
            _frontend_base(service, line.ref, recorded, found)
        elif line.context is not None:
            _own_context(service, line.ref, line.context, recorded, found)
        else:
            _registry_base(service, line.ref, pulling, recorded, found)
    return recorded


_FRONTEND_ADVICE = ("BuildKit fetches a build's frontend from its registry on every build, so "
                    "the build cannot run until the registry answers; or write the frontend's "
                    "digest in the Dockerfile: `# syntax=<ref>@sha256:<digest>`.")


def _frontend_base(service: str, ref: str, recorded: dict[str, tuple[str, str]],
                   found: _Bases) -> None:
    """The build's BuildKit frontend: a digest the Dockerfile or build.args
    writes is the release's own (`compose`); any other is probed and
    pinned (BUILDKIT_SYNTAX at that digest), whether the build pulls or
    not, as BuildKit resolves a frontend from its registry either way. In
    a rebuild, only a tracked one is built with."""
    key = frontend_key(ref)
    name = _parsed(service, f"the frontend {ref}", ref)
    if name.digest is not None:
        recorded[key] = (name.repository, name.digest)
        found.written.add((service, key))
        return
    if found.rebuild is not None:
        if key in found.rebuild:
            recorded[key] = (name.repository, found.rebuild[key])
            return
        found.unattended(service, key, "the supply-chain ledger does not track it, and "
                                       "BuildKit resolves a frontend from its registry")
    recorded[key] = (name.repository, _probe(service, ref, found.probe, found.probed,
                                             advice=_FRONTEND_ADVICE))


_DOCKER_IMAGE = "docker-image://"


def _own_context(service: str, ref: str, value: str, recorded: dict[str, tuple[str, str]],
                 found: _Bases) -> None:
    """A FROM naming the build's own additional context: a digest it pins
    is the release's own (`compose`), anything else is not tracked."""
    pinned = None
    if value.startswith(_DOCKER_IMAGE):
        try:
            pinned = parse_image_ref(value.removeprefix(_DOCKER_IMAGE))
        except ValueError:
            pinned = None
    if pinned is None or pinned.digest is None:
        if value.startswith(_DOCKER_IMAGE) or "://" in value:
            found.unattended(service, ref, f"the build's own additional context {value!r} "
                                           f"names a registry image or a URL")
        found.not_tracked(service, ref, f"it names the build's own additional context "
                                        f"{value!r}, which does not pin a registry digest")
        return
    recorded[ref] = (pinned.repository, pinned.digest)
    found.written.add((service, ref))
    found.unpinned.add((service, ref))


def _registry_base(service: str, ref: str, pulling: bool,
                   recorded: dict[str, tuple[str, str]], found: _Bases) -> None:
    name = _parsed(service, f"FROM {ref}", ref)
    if found.rebuild is not None and name.digest is None:
        if ref in found.rebuild:
            recorded[ref] = (name.repository, found.rebuild[ref])
            return
        if docker_containers.local_image(ref) is None:
            found.unattended(service, ref, "the supply-chain ledger does not track it, and "
                                           "this box's local image store does not have it")
    if not pulling and docker_containers.local_image(ref) is not None:
        # Built from the store as --no-pull and build.pull: false promise: a
        # named context would make BuildKit fetch it from its registry.
        if name.digest is not None:
            recorded[ref] = (name.repository, name.digest)
            found.written.add((service, ref))
            found.unpinned.add((service, ref))
            return
        found.not_tracked(service, ref, "the build takes it from this box's local image "
                                        "store (--no-pull, rollback or build.pull: false), "
                                        "and a pin would fetch it from its registry instead")
        found.local.add((service, ref))
        return
    if name.digest is not None:
        recorded[ref] = (name.repository, name.digest)
        found.written.add((service, ref))
        return
    recorded[ref] = (name.repository, _probe(service, ref, found.probe, found.probed,
                                             pulling=pulling))


_PULLING_ADVICE = ("If the registry is only unreachable for now, run the command again with "
                   "--no-pull: it builds on the base images in this box's local image store "
                   "(`docker image ls`). For a base image only this box has, set compose "
                   "`build: {pull: false}` on that service.")


def _probe(service: str, ref: str, probe: Probe, probed: dict[str, str], *,
           pulling: bool = True, advice: str | None = None) -> str:
    """The digest the registry serves for base `ref` now. Raises DockerError
    naming what to do when the registry cannot say."""
    if ref not in probed:
        try:
            probed[ref] = probe(ref)
        except ProbeError as e:
            if advice is None:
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
    """Approve what the release runs (`how`; a digest the release writes is
    `compose`), in the project's ledger, which then holds the release's
    services, bases and untracked bases only. A digest already approved
    keeps its approval time (the cooldown's candidates are dated from it);
    an entry whose ref or repository changed starts afresh. A base left
    untracked only because the build took it from the local image store
    keeps its entry and its seen history."""
    def change(ledger: Ledger) -> Ledger:
        services = {
            service: approved_entry(ledger.services.get(service), rd.refs[service], repository,
                                    digest, "compose" if (service, None) in rd.written else how,
                                    now, rd.image_ids[service])
            for service, (repository, digest) in rd.images.items()}
        bases = {
            service: {ref: approved_entry(ledger.bases.get(service, {}).get(ref), ref, repository,
                                          digest, "compose" if (service, ref) in rd.written
                                          else how, now, None)
                      for ref, (repository, digest) in refs.items()}
            for service, refs in rd.bases.items()}
        for service, ref in sorted(rd.local):
            kept = ledger.bases.get(service, {}).get(ref)
            if kept is not None:
                bases.setdefault(service, {})[ref] = kept
        return Ledger(project, services, bases, dict(rd.untracked))
    update_ledger(paths, project, change)


def approved_entry(entry: Entry | None, ref: str, repository: str, digest: str, how: How,
                   now: datetime, image_id: str | None) -> Entry:
    """`entry` (a fresh one when its ref or repository changed) approving
    `digest` by `how`; an approval of the same digest keeps its time."""
    if entry is None or entry.ref != ref or entry.repository != repository:
        entry = Entry(ref, repository, None, None, (), None, None)
    if entry.approved is not None and entry.approved.digest == digest:
        return replace(entry, approved=Approval(digest, how, entry.approved.at),
                       image_id=image_id)
    return approve(entry, digest, how, now, image_id)
