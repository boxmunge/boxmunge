# SPDX-License-Identifier: Apache-2.0
"""Before a release starts: its images, read, and who each service runs as.

Users depend on the images (Config.User, Config.Volumes), so deploy, stage
and promote pull the missing images first (`--policy missing`: what `up`
would pull anyway, so a redeploy never updates a registry image behind
container-update's back), resolve the digest of every image and build base
the release runs (supply_chain.release_digests), render them into the
overlay the build reads, build, then inspect the images, decide
each service's user (run_as.effective_user), check what that means for the
service's data (deploy_checks) and record the decision. Profiled services
are included: `up <service>` (restore) starts them from the same record.

Bases are probed in a pulling build: unless the operator passed --no-pull
or the command is a rollback (deploy_build).

A release that recorded the digests it ran (a staged slot's, for its
promote; a rollback target's, from the deploy history) runs exactly
those: they are rendered before the pull, so a missing image is fetched
by its digest, and nothing is resolved again (supply_chain.release_record).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from boxmunge.commands import deploy_checks
from boxmunge.commands.deploy_build import build_services, local_base_builds
from boxmunge import docker_containers
from boxmunge.compose_images import built_image_name, is_platform_image
from boxmunge.docker_containers import ImageFacts, image_facts
from boxmunge.docker_run import DockerError, run as _run
from boxmunge.log import log_operation, log_warning
from boxmunge.paths import BoxPaths
from boxmunge.redeploy_hint import deploy_known_good, redeploy_or_bare
from boxmunge.release_target import (
    DeployRefused, ReleaseTarget, as_written, compose_users, resolved_services,
)
from boxmunge.run_as import (
    SOURCE_MANIFEST, RunAsError, ServiceUser, declared_user, describe, effective_user,
    read_users, write_users,
)
from boxmunge.staged_release import SLOT_DIGESTS
from boxmunge.state import StateError
from boxmunge.supply_chain.image_ids import log_refresh
from boxmunge.supply_chain.ledger import Ledger, read_ledger
from boxmunge.supply_chain.refs import is_frontend, parse_image_ref, recorded_digests
from boxmunge.supply_chain.registry_probe import probe_digest
from boxmunge.supply_chain.release_digests import (
    Probe, ReleaseDigests, resolve_release_digests, runtime_bases,
)
from boxmunge.user_entries import service_entry
from boxmunge.userns.offset import RemapError, remap_offset

_BUILD_TIMEOUT = 1800
CANDIDATE = "boxmunge-candidate"
# Writes the overlay the build reads with the release's resolved digests.
Render = Callable[[ReleaseDigests], None]


@dataclass(frozen=True)
class Recorded:
    """The digests a release recorded, run instead of resolved."""
    digests: ReleaseDigests
    where: str    # the record, as a refusal names it
    instead: str  # what to do when it does not fit the release


_ADMITTED: ContextVar[tuple[str, ReleaseDigests] | None] = ContextVar("admitted_release", default=None)


@contextmanager
def admitted_release(project, digests):
    """For one verified job: use the existing recorded-digest execution path."""
    token = _ADMITTED.set((project, digests))
    try:
        yield
    finally:
        _ADMITTED.reset(token)


@dataclass(frozen=True)
class ReleasePrep:
    """Who each service runs as, and the digests the release runs."""
    users: dict[str, ServiceUser]
    digests: ReleaseDigests


def candidate_name(compose_project: str, service: str) -> str:
    """Where a service's not yet approved image waits for the switch: a
    build, or a held-back registry image pulled again."""
    return f"{built_image_name(compose_project, service)}:{CANDIDATE}"


def _pull_again(target: ReleaseTarget, services: dict[str, dict],
                again: list[str]) -> dict[str, str]:
    """Pull the held-back images again under their candidate names; their
    real tags keep naming the images that run, until the switch. Returns
    {service: the ref its user is decided from}."""
    refs = {n: str(services[n]["image"]) for n in again}
    before = {n: docker_containers.local_image(r) for n, r in refs.items()}
    print(f"  Pulling {', '.join(again)} again: its image's USER changed...")
    _run([*target.command(), "pull", "--ignore-buildable", "--policy", "always", "--", *again],
         cwd=target.compose.cwd, timeout=_BUILD_TIMEOUT)
    decided = {}
    for name, ref in refs.items():
        pulled = docker_containers.local_image(ref)
        if pulled is None:
            raise DockerError(f"{ref} is not in the local image store after the pull")
        decided[name] = candidate_name(target.compose_project, name)
        _run(["docker", "tag", pulled.image_id, decided[name]], capture=True)
        if before[name] is not None:
            _run(["docker", "tag", before[name].image_id, ref], capture=True)
    return decided


def build_and_pull(target: ReleaseTarget, services: dict[str, dict],
                   refetch: frozenset[str] = frozenset(), *, pull: bool, ledger: Ledger,
                   rerun: str, render: Render, probe: Probe = probe_digest,
                   recorded: Recorded | None = None,
                   paths: BoxPaths | None = None,
                   ) -> tuple[dict[str, str], ReleaseDigests]:
    """Pull what is missing and `refetch` again under candidate names,
    resolve the release's digests and bases (`pull`: bases probed), have
    `render` write them into the overlay `target` builds from, then build.
    Returns ({service: ref to decide its user from: a candidate, the
    approved image a kept service runs, or a recorded image}, the digests).
    `ledger`, `rerun`: as resolve_release_digests. `recorded`: the digests
    the release recorded, run instead of resolved (_run_recorded), which
    never take the keep-approved rule. `paths` enables operational logging
    of local image ID refreshes and the record of pulled bases."""
    builds = sorted(n for n, s in services.items() if s.get("build") is not None)
    pulls = sorted(n for n, s in services.items() if s.get("build") is None
                   and isinstance(s.get("image"), str) and not is_platform_image(s["image"]))
    if recorded is not None:
        return _run_recorded(target, services, recorded, builds, pulls, pull=pull,
                             render=render, paths=paths)
    again = sorted(n for n in pulls if n in refetch)
    decided = _pull_again(target, services, again) if again else {}
    rest = [n for n in pulls if n not in refetch]
    if rest:
        _run([*target.command(), "pull", "--ignore-buildable", "--policy", "missing", "--", *rest],
             cwd=target.compose.cwd, timeout=_BUILD_TIMEOUT)
    local = local_base_builds(target) if pull and builds else frozenset()
    digests = resolve_release_digests(target, services, pull=pull, ledger=ledger, rerun=rerun,
                                      local_builds=local, decided=decided, probe=probe,
                                      paths=paths)
    render(digests)
    if builds:
        build_services(paths, target, builds, pull=pull, unpinned=digests.unpinned_builds)
    return {**decided, **digests.kept_refs}, digests


def _run_recorded(target: ReleaseTarget, services: dict[str, dict], recorded: Recorded,
                  builds: list[str], pulls: list[str], *, pull: bool, render: Render,
                  paths: BoxPaths | None,
                  ) -> tuple[dict[str, str], ReleaseDigests]:
    """Render the recorded digests, pull what is missing (by digest), and
    build on the recorded bases. Each registry service's user is decided
    from its recorded image, never from what its tag names now, and no
    image is pulled again under a candidate name: a held-back USER change
    belongs to an image this release does not run. DeployRefused when the
    record does not fit the release (_record_problems)."""
    rd = recorded.digests
    problems = _record_problems(services, recorded, builds, pulls)
    if problems:
        raise DeployRefused([*problems, f"It is not this release's record: {recorded.instead}"])
    rendered = rd if pull else _bases_from_store(rd)
    render(rendered)
    if pulls:
        _run([*target.command(), "pull", "--ignore-buildable", "--policy", "missing", "--", *pulls],
             cwd=target.compose.cwd, timeout=_BUILD_TIMEOUT)
    if builds:
        build_services(paths, target, builds, pull=pull, unpinned=rendered.unpinned_builds)
    # History and staged slots keep registry identity across store migrations,
    # but the next ledger and deploy record must use the current store's IDs.
    ids = {}
    for service, (repository, digest) in rd.images.items():
        ref = f"{repository}@{digest}"
        local = docker_containers.local_image(ref)
        if local is None:
            raise DockerError(f"service {service}: recorded image {ref} is not in the "
                              f"local image store after the pull")
        if digest not in recorded_digests(repository, local.repo_digests):
            raise DockerError(f"service {service}: recorded image {ref} names image "
                              f"{local.image_id}, which does not record that digest")
        ids[service] = local.image_id
        if paths is not None:
            log_refresh(paths, target.project, service, digest,
                        rd.image_ids[service], local.image_id)
    rd = replace(rd, image_ids=ids, runtime=runtime_bases(target, services))
    return {s: f"{r}@{d}" for s, (r, d) in rd.images.items()}, rd


def _record_problems(services: dict[str, dict], recorded: Recorded, builds: list[str],
                     pulls: list[str]) -> list[str]:
    """Why `recorded` is not the record of a release with `services`: it
    names other services, or another repository (or digest) than a
    service's compose image."""
    rd = recorded.digests
    named = (sorted(rd.images), sorted(rd.bases))
    if named != (pulls, builds):
        return [f"{recorded.where} names registry services {named[0]} and build services "
                f"{named[1]}, but the release has {pulls} and {builds}"]
    problems = []
    for service in pulls:
        image = str(services[service]["image"])
        repository, digest = rd.images[service]
        try:
            name = parse_image_ref(image)
        except ValueError as e:
            problems.append(f"service {service}: image {image}: {e}")
            continue
        if name.repository != repository or name.digest not in (None, digest):
            problems.append(f"service {service}: {recorded.where} records {repository}@{digest}, "
                            f"but compose.yml names {image}")
    return problems


def _bases_from_store(rd: ReleaseDigests) -> ReleaseDigests:
    """For a build without --pull: each recorded base the local image store
    already holds under the ref its FROM names, at the recorded digest, is
    built from the store (unpinned), so the build needs no registry. A base
    the store holds another image for, or not at all, stays pinned: BuildKit
    fetches it by its recorded digest. Each is printed."""
    store = set()
    for service, refs in sorted(rd.bases.items()):
        for ref, (repository, digest) in sorted(refs.items()):
            if (service, ref) in rd.unpinned or is_frontend(ref):
                continue    # BuildKit resolves a frontend from its registry: stays pinned
            local = docker_containers.local_image(ref)
            try:
                held = local is not None and digest in recorded_digests(repository,
                                                                     local.repo_digests)
            except ValueError as e:
                raise DeployRefused([f"service {service}: the local image {ref}: {e}"]) from e
            if held:
                store.add((service, ref))
                print(f"  service {service}: FROM {ref} is built from this box's image store, "
                      f"which holds it at the recorded digest")
            else:
                print(f"  service {service}: FROM {ref} is not in this box's image store at "
                      f"the recorded digest {digest}: the build fetches it by that digest "
                      f"from its registry")
    return replace(rd, unpinned=rd.unpinned | frozenset(store))


def decide_users(services: dict[str, dict], facts: dict[str, ImageFacts],
                 manifest: dict[str, Any], carried: dict[str, ServiceUser] | None = None,
                 ) -> tuple[dict[str, ServiceUser], list[str]]:
    """(every service's user, warnings). DeployRefused lists every service
    that needs a declaration, so the operator adds them in one pass. A
    rollback passes the record as `carried`: the release it restores may
    predate its services' declarations, and a recorded decision about a
    service's data stands until a deploy makes another."""
    users: dict[str, ServiceUser] = {}
    refusals: list[str] = []
    warnings: list[str] = []
    for name, svc in sorted(services.items()):
        try:
            users[name] = effective_user(name, svc, manifest, facts[name].user)
        except RunAsError as e:
            if carried and name in carried:
                users[name] = carried[name]
                warnings.append(f"service {name}: the restored release does not say who it "
                                f"runs as, so it keeps its recorded user, "
                                f"{describe(carried[name])}")
            else:
                refusals.append(str(e))
    if len(refusals) > 1:
        refusals.append("Several services need a declaration: merge their blocks under the "
                        "one services: key of manifest.yml")
    if refusals:
        raise DeployRefused(refusals)
    return users, warnings


def _log_opt_outs(paths: BoxPaths, target: ReleaseTarget, manifest: dict[str, Any],
                  users: dict[str, ServiceUser], component: str) -> None:
    """Root and image declarations are logged with their reason at every
    deploy, as profile: off is."""
    for name, user in sorted(users.items()):
        if user.source == SOURCE_MANIFEST and user.user in (None, "0:0"):
            _value, reason = declared_user(manifest.get("security"),
                                           service_entry(manifest, name))
            log_operation(component, f"service {name} runs as {describe(user)}, reason: "
                          f"{reason}", paths, project=target.project)


def _rerun(paths: BoxPaths, target: ReleaseTarget, component: str) -> str:
    if target.staging:
        return f"stage {target.project}"
    if component == "rollback":
        return f"rollback {target.project}"
    return redeploy_or_bare(paths, target.project)


def _report_resolution(paths: BoxPaths, target: ReleaseTarget, digests: ReleaseDigests,
                       component: str) -> None:
    """Say, per registry service, whether it keeps its approved digest or
    runs what its tag names; an approved digest it could not keep warns."""
    for note in digests.notes:
        line = f"service {note.service}: {note.text}"
        if note.warning:
            print(f"  WARNING: {line}")
            log_warning(component, line, paths, project=target.project)
        else:
            print(f"  {line}")


def _recorded(paths: BoxPaths, target: ReleaseTarget, component: str,
              digests: ReleaseDigests | None) -> Recorded | None:
    """Where `digests` were recorded, and the way out when they do not fit:
    a promote's slot (stage again), or a rollback target's history entry
    (deploy a known-good release: rolling back again would read the same
    entry)."""
    if digests is None:
        return None
    p = target.project
    if _ADMITTED.get() is not None:
        return Recorded(digests, "the verified job admission plan", "inspect the project and request a new action")
    if component == "promote":
        return Recorded(digests, f"the staged slot's {SLOT_DIGESTS}",
                        f"stage the release again (`stage {p}`), then promote")
    return Recorded(digests, f"the deploy history entry for this release in "
                             f"{paths.project_deploy_state(p)}",
                    f"deploy a known-good release instead: {deploy_known_good(paths, p)}")


def _warn_unresolved(paths: BoxPaths, target: ReleaseTarget, digests: ReleaseDigests,
                     component: str) -> None:
    for line in digests.unresolved_bases:
        warning = (f"{line}; the build resolves that base itself and the supply-chain "
                   f"ledger does not record it (base not tracked)")
        print(f"  WARNING: {warning}")
        log_warning(component, warning, paths, project=target.project)


def prepare_release_users(paths: BoxPaths, target: ReleaseTarget, manifest: dict[str, Any], *,
                          component: str, pull: bool, render: Render, rollback: bool = False,
                          refetch: frozenset[str] = frozenset(),
                          recorded: ReleaseDigests | None = None) -> ReleasePrep:
    """Pull, resolve the digests (`render` writes them into the overlay
    `target` reads), build, inspect, decide and check every service's user;
    nothing is recorded (record_release_users does, once the release's
    configs are prepared, and the switch approves the digests). `pull`:
    probe the bases and build with --pull what they leave unpinned
    (build_and_pull). A rollback keeps what the record decided; one with
    no record only builds, and decides no users. `refetch`: services whose
    registry image is pulled again (a USER change container-update held
    back). `recorded`: the digests the release recorded, which it runs
    and nothing resolves (build_and_pull). Raises DeployRefused,
    DockerError or RunAsError (the record cannot be read)."""
    admitted = _ADMITTED.get()
    if admitted is not None:
        if admitted[0] != target.project or recorded is not None and recorded != admitted[1]:
            raise DeployRefused(["Approved release images do not match this project or recorded release. Nothing was started; request a new action."])
        recorded = admitted[1]
    carried = read_users(paths, target.project, staging=target.staging) if rollback else None
    try:
        ledger = read_ledger(paths, target.project)
    except StateError as e:
        raise DeployRefused([str(e)]) from e
    model, services = resolved_services(target)
    decide_from, digests = build_and_pull(target, services, refetch, pull=pull, ledger=ledger,
                                          rerun=_rerun(paths, target, component),
                                          render=render,
                                          recorded=_recorded(paths, target, component,
                                                             recorded), paths=paths)
    _report_resolution(paths, target, digests, component)
    _warn_unresolved(paths, target, digests, component)
    if carried == {}:
        # A rollback of a project whose users no deploy has decided: it
        # goes back to running as its images say, as it did; its next
        # deploy decides.
        print("  No deploy has decided this project's users yet; the restored release "
              "runs its services as their images say until the next deploy.")
        return ReleasePrep({}, digests)
    facts = {name: image_facts(decide_from.get(name, str(svc.get("image"))))
             for name, svc in services.items()}
    users, warnings = decide_users(as_written(services, compose_users(target)), facts,
                                   manifest, carried)
    try:
        offset = remap_offset(paths)
    except RemapError as e:
        raise DeployRefused([str(e)]) from e
    rerun = f"boxmunge rollback {target.project}" if component == "rollback" else None
    refusals, data_warnings = deploy_checks.release_problems(
        paths, target, model, services, facts, users, offset, rerun=rerun)
    for warning in warnings + data_warnings:
        print(f"  WARNING: {warning}")
        log_warning(component, warning, paths, project=target.project)
    if refusals:
        raise DeployRefused(refusals)
    return ReleasePrep(users, digests)


def record_release_users(paths: BoxPaths, target: ReleaseTarget, manifest: dict[str, Any],
                         users: dict[str, ServiceUser], *, component: str) -> None:
    """Write the decision (nothing when nothing was decided) and log the
    root and image declarations with their reasons."""
    if not users:
        return
    write_users(paths, target.project, users, staging=target.staging)
    _log_opt_outs(paths, target, manifest, users, component)
