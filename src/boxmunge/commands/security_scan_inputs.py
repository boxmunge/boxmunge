# SPDX-License-Identifier: Apache-2.0
"""Inputs to a per-project CVE scan: manifest meta, images, suppressions.

Split from security_scan_core.py so the scan body stays focused on
evaluating and persisting. Everything here reads on-box files, Compose's
resolved model and Docker's containers, and turns them into validated
values. A malformed per-project input raises
ProjectScanError (a RuntimeError) naming the project, so the fleet scan can
report that one project and carry on with the rest (audit B-12).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from boxmunge import docker_containers
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.compose_images import describe_image
from boxmunge.compose_resolve import ComposeResolveError, resolve_deployed_config
from boxmunge.cve import hardening
from boxmunge.cve.hardening import (
    HardeningProfile, UpcomingHardening, calculate_hardening_penalty,
    effective_hardening_profile, hardening_profile_from_compose,
)
from boxmunge.cve.policy import PolicyError, Posture, ProjectDecision, parse_posture
from boxmunge.cve.security_policy import security_policy
from boxmunge.cve.scan_state import (
    BASIS_CONTAINERS, BASIS_STARTUP_IMAGES, NO_CONTAINER_REASON, decisions_from_scan_state,
    prior_judged_on, read_scan_state,
)
from boxmunge.cve.suppressions import Suppression, SuppressionsError, load_suppressions
from boxmunge.deployed_inventory import (
    DeployedInventory, InventoryError, load_deployed_inventory, startup_image_ref,
)
from boxmunge.docker_run import DockerError
from boxmunge.compose import ComposeError, prepare_compose_override
from boxmunge.lifecycle import BlockReason, is_blocked
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.supply_chain.start_check import digest_identity_problem
from boxmunge.security_overlay import (
    PROFILE_OFF, effective_profile, resolve_security, services_with_off_profile,
)


class ProjectScanError(RuntimeError):
    """A per-project scan input is missing or malformed."""


@dataclass(frozen=True)
class ProjectMeta:
    """The manifest facts a scan needs, validated once."""

    manifest: dict[str, Any]
    posture: Posture
    dangerously: bool
    declared_runtimes: Any
    hosts: list[str]
    compose_files: list[str]
    # security.autofix: whether a fixable finding is patched (cve autofix).
    autofix: bool = True

    def policy(self) -> dict[str, Any]:
        return security_policy(posture=self.posture, dangerously=self.dangerously,
                               runtimes=self.declared_runtimes)


@dataclass(frozen=True)
class ScanTarget:
    """One image to scan, and the manifest service it belongs to."""

    service: str
    image_ref: str
    tier: str | None = None


def project_suppressions_path(paths: BoxPaths, project: str) -> Path:
    return paths.project_dir(project) / "security" / "suppressions.yml"


def project_compose_files(paths: BoxPaths, project: str) -> list[str]:
    """compose.yml plus the generated overlay when it exists."""
    files = ["compose.yml"]
    if paths.project_compose_override(project).exists():
        files.append("compose.boxmunge.yml")
    return files


def load_project_meta(paths: BoxPaths, project: str) -> ProjectMeta:
    """Load the manifest, validate the security: block."""
    return project_meta(project, load_manifest(paths.project_manifest(project)),
                        project_compose_files(paths, project))


def project_meta(project: str, manifest: dict[str, Any],
                 compose_files: list[str]) -> ProjectMeta:
    """Validate a manifest's security: block (the deployed one's, or a
    release's not yet deployed)."""
    sec_block = manifest.get("security") or {}
    if not isinstance(sec_block, dict):
        raise ProjectScanError(
            f"project {project!r}: manifest security: must be a mapping, "
            f"got {type(sec_block).__name__}"
        )
    try:
        posture = parse_posture(sec_block.get("posture") or "balanced")
    except PolicyError as e:
        raise ProjectScanError(f"project {project!r}: {e}") from e
    ddq = sec_block.get("dangerously_disable_quarantine", False)
    if not isinstance(ddq, bool):
        raise ProjectScanError(
            f"project {project!r}: security.dangerously_disable_quarantine "
            f"must be true or false, got {ddq!r}"
        )
    autofix = sec_block.get("autofix", True)
    if not isinstance(autofix, bool):
        raise ProjectScanError(
            f"project {project!r}: security.autofix must be true or false, got {autofix!r}")
    return ProjectMeta(
        manifest=manifest,
        posture=posture,
        dangerously=ddq,
        declared_runtimes=sec_block.get("runtimes"),
        hosts=list(manifest.get("hosts") or []),
        compose_files=compose_files,
        autofix=autofix,
    )


@dataclass(frozen=True)
class ProjectHardening:
    """The hardening the policy judges a project with, and, until 0.12
    enforces the stricter rule, the profile it will judge from then on
    (None: nothing differs). The policy judges findings under ``upcoming``
    only on a posture where the penalty can decide downtime (strict,
    paranoid)."""

    applied: HardeningProfile
    upcoming: UpcomingHardening | None


def _overlay_view(meta: ProjectMeta, services: Any) -> tuple[dict[str, Any], set[str]]:
    """Per service: what the overlay applies to it, and whether it gives it
    a read-only root (only the manifest's declared services get one)."""
    project_sec = meta.manifest.get("security")
    declared = meta.manifest.get("services") or {}
    applied: dict[str, Any] = {}
    read_only_by_overlay: set[str] = set()
    for svc in services:
        entry = declared.get(svc)
        svc_sec = entry.get("security") if isinstance(entry, dict) else None
        applied[svc] = resolve_security(project_sec, svc_sec)
        if isinstance(entry, dict) and effective_profile(project_sec, svc_sec) != PROFILE_OFF:
            read_only_by_overlay.add(svc)
    return applied, read_only_by_overlay


def _strict_profile(meta: ProjectMeta, model: dict[str, Any]) -> HardeningProfile:
    applied, read_only_by_overlay = _overlay_view(meta, model.get("services") or {})
    return effective_hardening_profile(model, applied, read_only_by_overlay)


def _legacy_profile(meta: ProjectMeta, model: dict[str, Any]) -> HardeningProfile:
    """The 0.10.1 judgement: every service the manifest does not put on
    profile off counts as overlay-hardened, declared or not, and the
    manifest's relaxations are not looked at."""
    off = {svc for svc, _ in services_with_off_profile(meta.manifest)}
    return hardening_profile_from_compose(
        model, services_with_overlay=set(model.get("services") or {}) - off)


def hardening_profile(meta: ProjectMeta, user_model: dict[str, Any]) -> ProjectHardening:
    """Overlay-aware hardening profile for the penalty calculation.

    ``user_model`` is compose.yml as Compose resolves it, so a setting that
    arrives through `include:` or `extends:` counts. The strict rule judges
    each service with what boxmunge's overlay applies to it, resolved from
    the same security blocks the overlay is built from: no penalty for an
    overlay default the project did not redeclare, and a manifest relaxation
    the overlay emits (no_new_privileges: false, cap_add) counts as a
    deviation. The overlay gives a read-only root only to the manifest's
    declared services, so a compose-only service is read-only only when
    compose.yml says so.

    Until STRICT_HARDENING_PENALTY_ENFORCED, the profile applied is the
    0.10.1 one; the strict one rides along when it would penalise more, with
    the services that make the difference.
    """
    strict = _strict_profile(meta, user_model)
    if hardening.STRICT_HARDENING_PENALTY_ENFORCED:
        return ProjectHardening(strict, None)
    legacy = _legacy_profile(meta, user_model)
    if calculate_hardening_penalty(strict) <= calculate_hardening_penalty(legacy):
        return ProjectHardening(legacy, None)
    services = user_model.get("services") or {}
    stricter = tuple(
        name for name, svc in services.items()
        if calculate_hardening_penalty(_strict_profile(meta, {"services": {name: svc}}))
        > calculate_hardening_penalty(_legacy_profile(meta, {"services": {name: svc}})))
    return ProjectHardening(legacy, UpcomingHardening(strict, stricter))


def load_user_model(paths: BoxPaths, project: str) -> dict[str, Any]:
    """compose.yml resolved on its own: the user's settings, before the overlay."""
    try:
        return resolve_deployed_config(
            paths.project_dir(project), ["compose.yml"], project,
            user_compose=paths.project_dir(project) / "compose.yml")
    except ComposeResolveError as e:
        raise ProjectScanError(f"project {project!r}: {e}") from e


def load_all_suppressions(paths: BoxPaths, project: str) -> tuple[Suppression, ...]:
    """Project suppressions first (they win on collision), then host-scoped."""
    try:
        project_supps = load_suppressions(project_suppressions_path(paths, project))
    except SuppressionsError as e:
        raise ProjectScanError(
            f"Failed to load suppressions for {project!r}: {e}"
        ) from e
    try:
        host_supps = load_suppressions(paths.host_suppressions, scope="host")
    except SuppressionsError as e:
        raise ProjectScanError(f"Failed to load host-scoped suppressions: {e}") from e
    return project_supps + host_supps


@dataclass(frozen=True)
class ImageInventory:
    """What to scan for one project, and what could not be scanned."""

    basis: str
    # Why the platform has the project stopped (startup-images basis only).
    stopped_reason: str | None
    targets: list[ScanTarget] = field(default_factory=list)
    # service → why its image cannot be identified.
    unidentified: dict[str, str] = field(default_factory=dict)
    # Services `up` does not start (inactive profile, zero replicas) that
    # have no container.
    not_started: list[str] = field(default_factory=list)
    # Scan targets' image refs that only a build stage uses: findings there
    # alert and do not block (plugin_runtime_base).
    build_only: set[str] = field(default_factory=set)


def scanned_plugins(paths: BoxPaths) -> dict[str, Any]:
    """Every plugin registration, source or signed registry release. Fleet
    scans judge these through the plugin path: scan and alert, never a
    project quarantine (a plugin's container, host and restart belong to
    root's runtime, not to its project files)."""
    from boxmunge.plugin_store import installed
    try:
        return {name: entry for name, entry in installed(paths).items()
                if (entry.release or {}).get("kind", "registry") in ("source", "registry")}
    except (OSError, ValueError) as exc:
        raise ProjectScanError(f"Cannot read plugin registrations: {exc}") from exc


def is_registry_plugin(entry: Any) -> bool:
    return (entry.release or {}).get("kind", "registry") == "registry"


def _registry_inventory(plugin: str, image_id: str, *, running: bool) -> ImageInventory:
    """A signed registry release has no build inputs on this box: the image
    is everything that runs. Fleet scans (`running`) also cover every
    existing container, as for source plugins."""
    from boxmunge.supply_chain.refs import DIGEST_RE
    if not DIGEST_RE.fullmatch(image_id):
        raise ProjectScanError(f"Plugin {plugin!r} needs a local sha256 image ID")
    refs = {image_id: "ui"}
    if running:
        try:
            for container in docker_containers.project_containers(plugin):
                refs[container.image_ref] = "ui"
        except DockerError as exc:
            raise ProjectScanError(f"Plugin {plugin!r}: {exc}") from exc
    inventory = ImageInventory(BASIS_STARTUP_IMAGES, None)
    inventory.targets.extend(ScanTarget(service, ref) for ref, service in refs.items())
    return inventory


def plugin_inventory(paths: BoxPaths, plugin: str, *,
                     image_id: str | None = None, registry: bool = False) -> ImageInventory:
    """The selected built image and the ledger's pinned build inputs.

    Fleet scans also cover every existing container, since registration
    alone cannot prove which images still run. Admission scans only the
    candidate, never containers from the release it would replace.
    """
    from boxmunge.supply_chain.ledger import read_ledger
    from boxmunge.supply_chain.refs import DIGEST_RE
    entry = scanned_plugins(paths).get(plugin)
    if registry or entry is not None and is_registry_plugin(entry):
        if image_id is not None:  # a candidate (no registration yet at first install)
            return _registry_inventory(plugin, image_id, running=False)
        if entry is None:
            raise ProjectScanError(f"Plugin {plugin!r} has no registration")
        from boxmunge.plugin_registry_update import local_image
        try:
            current = local_image(entry.release["image"])
        except ValueError as exc:
            raise ProjectScanError(f"Plugin {plugin!r}: its image {entry.release['image']} "
                                   f"cannot be resolved locally: {exc}") from exc
        return _registry_inventory(plugin, current, running=True)
    if entry is None:
        raise ProjectScanError(f"Plugin {plugin!r} has no registration")
    selected = image_id if image_id is not None else entry.release["image_id"]
    if not isinstance(selected, str) or not DIGEST_RE.fullmatch(selected):
        raise ProjectScanError(f"Plugin {plugin!r} needs a local sha256 image ID")
    inventory = ImageInventory(BASIS_STARTUP_IMAGES, None)
    refs = {selected: "ui"}
    try:
        if image_id is None:
            for container in docker_containers.project_containers(plugin):
                refs[container.image_ref] = "ui"
        ledger = read_ledger(paths, plugin)
    except (DockerError, StateError) as exc:
        raise ProjectScanError(f"Plugin {plugin!r}: {exc}") from exc
    if "ui" not in ledger.bases:
        inventory.unidentified["ui:bases"] = "no recorded build bases; rebuild the plugin"
    from boxmunge.plugin_runtime_base import runtime_base
    gating: set[str] = set()
    try:
        known, runtime_refs = runtime_base(paths, plugin, selected)
    except (OSError, ValueError) as exc:
        raise ProjectScanError(f"Plugin {plugin!r}: its runtime base record is unusable: {exc}") from exc
    for service, bases in ledger.bases.items():
        for ref, base in bases.items():
            label = f"{service}:base:{ref}"
            if base.approved is None:
                inventory.unidentified[label] = "base has no approved digest"
            else:
                base_ref = f"{base.repository}@{base.approved.digest}"
                refs.setdefault(base_ref, label)
                # No record for this image: its runtime base is unknown, so every base gates.
                if known and ref not in runtime_refs:
                    inventory.build_only.add(base_ref)
                else:
                    gating.add(base_ref)
    inventory.build_only.difference_update(gating)  # one image can sit under two refs
    for service, bases in ledger.untracked.items():
        for base in bases:
            inventory.unidentified[f"{service}:base:{base.from_ref}"] = base.why
    inventory.targets.extend(ScanTarget(service, ref, "built") for ref, service in refs.items())
    return inventory


def stopped_reason(paths: BoxPaths, project: str) -> str | None:
    """Why the platform has the project stopped on purpose, or None.

    Read from boxmunge's own state (pause, quarantine and health-monitor
    stop markers), never inferred from which containers happen to exist.
    """
    block = is_blocked(project, paths)
    if block:
        return block.reason.value
    if is_monitor_stopped(project, paths):
        return "stopped by the health monitor"
    return None


def _manifest_first(manifest: dict[str, Any], deployed: DeployedInventory) -> list[str]:
    names = list(manifest.get("services") or {})
    return names + [n for n in deployed.services if n not in names]


def identify_images(manifest: dict[str, Any], deployed: DeployedInventory) -> ImageInventory:
    """The image of every container the project has, by service.

    Every service is covered, not only those the manifest lists: databases,
    caches and sidecars run too (audit B-10), wherever the resolved model
    defines them. Each container is scanned by the image it was created
    from, never by the image its tag names now, since a pull moves the tag
    without touching running containers. A service with no container is
    inactive only when `up` does not start it (an inactive profile, zero
    replicas); otherwise it is unidentified, so the scan is incomplete
    rather than silently smaller.
    """
    inventory = ImageInventory(BASIS_CONTAINERS, None)
    for service in _manifest_first(manifest, deployed):
        deployed_svc = deployed.services.get(service)
        if deployed_svc is None or not deployed_svc.containers:
            if deployed_svc is not None and not deployed_svc.expected:
                inventory.not_started.append(service)
            else:
                inventory.unidentified[service] = NO_CONTAINER_REASON
            continue
        refs = dict.fromkeys(c.image_ref for c in deployed_svc.containers)
        inventory.targets.extend(ScanTarget(service, ref) for ref in refs)
    return inventory


def identify_startup_images(
    manifest: dict[str, Any], deployed: DeployedInventory, reason: str,
) -> ImageInventory:
    """For a project the platform stopped on purpose (paused, quarantined,
    stopped by the health monitor): the image of every container it still
    has, plus the images `compose up` would start.

    Such a project's containers may be gone (a monitor stop removes them; a
    prune removes stopped ones), and a pull may have moved its tags since
    they were created. Bringing it back (resume, recover) starts what each
    service's image reference names now, so that is scanned, and a resume
    re-scan checks exactly what the resume will run. A stop marker does not
    prove nothing runs (a stop can fail after the marker is written; `stop`
    leaves one-off containers), so every existing container is scanned too:
    the scan never covers less than what is running. The one exception is a
    stopped container of a service `up` starts that was created from
    another image reference than the one `up` starts (a skip-cooldown
    approved a new digest on a quarantined project, say): its configuration
    differs, so `up` always recreates it, and its image is not what comes
    back.
    """
    inventory = ImageInventory(BASIS_STARTUP_IMAGES, reason)
    for service in _manifest_first(manifest, deployed):
        deployed_svc = deployed.services.get(service)
        if deployed_svc is None:
            inventory.unidentified[service] = (
                "is in the manifest but not in the resolved compose model, so "
                "no image would be started for it"
            )
            continue
        containers = deployed_svc.containers
        refs = dict.fromkeys(c.image_ref for c in containers)
        if deployed_svc.expected:
            ref = startup_image_ref(deployed.project, deployed_svc)
            image = docker_containers.local_image(ref)
            if image is None:
                inventory.unidentified[service] = (
                    f"the image `compose up` would start ({describe_image(ref)}) is not in the "
                    f"local image store; pull or build it, then scan again"
                )
            else:
                refs = dict.fromkeys(c.image_ref for c in containers
                                     if not _replaced_by_up(c, ref))
                refs[image.image_ref] = None
        elif not refs:
            inventory.not_started.append(service)
        inventory.targets.extend(ScanTarget(service, r) for r in refs)
    return inventory


def _replaced_by_up(container: docker_containers.ProjectContainer, ref: str) -> bool:
    """Whether `up` (starting `ref`) recreates this stopped container rather
    than start it again. Docker records every container's reference; a
    container without one cannot be judged, which is a fault, not a guess."""
    if container.running or container.oneoff:
        return False
    if container.created_from is None:
        raise ProjectScanError(f"container {container.name}: Docker did not say which image "
                               f"reference it was created from")
    return container.created_from != ref


def identify(paths: BoxPaths, project: str, meta: ProjectMeta) -> ImageInventory:
    """What to scan for one project, by the rule its lifecycle state selects."""
    try:
        deployed = load_deployed_inventory(paths.project_dir(project), meta.compose_files, project)
        reason = stopped_reason(paths, project)
        if reason is None:
            return identify_images(meta.manifest, deployed)
        if reason == BlockReason.QUARANTINED.value:
            deployed = _starting_approved(paths, project, deployed)
        return identify_startup_images(meta.manifest, deployed, reason)
    except (InventoryError, DockerError) as e:
        raise ProjectScanError(f"project {project!r}: {e}") from e


def _start_problem(paths: BoxPaths, project: str, deployed: DeployedInventory) -> str | None:
    overlay = paths.project_compose_override(project)
    starting = {name: svc.image for name, svc in deployed.services.items()
                if svc.expected and svc.image}
    try:
        return digest_identity_problem(paths, project, overlay if overlay.exists() else None,
                                       starting, switching=False)
    except StateError as e:
        return str(e)


def _starting_approved(paths: BoxPaths, project: str,
                       deployed: DeployedInventory) -> DeployedInventory:
    """A quarantined project's model, starting exactly the digests its
    ledger approves. The lift (security resume, or the scan's own) renders
    the overlay from the ledger before its `up`, so a scan that judged an
    overlay rendered before an approval (a skip-cooldown stopped between
    the two, say) would judge images the lift does not start. So an overlay
    that does not run the approved digests is rendered again here, under
    the scan's project lock, and the model resolved again; one that still
    does not is a ProjectScanError, never scanned around."""
    problem = _start_problem(paths, project, deployed)
    if problem is None:
        return deployed
    try:
        prepare_compose_override(paths, load_manifest(paths.project_manifest(project)),
                                 component="cve-scan")
    except (ComposeError, ManifestError, StateError, OSError, ValueError, DockerError) as e:
        raise ProjectScanError(f"project {project!r}: its overlay does not start the approved "
                               f"digests ({problem}), and rendering it again failed: "
                               f"{e}") from e
    deployed = load_deployed_inventory(paths.project_dir(project),
                                       project_compose_files(paths, project), project)
    problem = _start_problem(paths, project, deployed)
    if problem is not None:
        raise ProjectScanError(f"project {project!r}: after rendering its overlay again, "
                               f"the lift would still not start the approved digests: "
                               f"{problem}")
    return deployed


def load_prior_decisions(
    paths: BoxPaths, project: str,
) -> tuple[tuple[ProjectDecision, ...], date | None]:
    """The previous scan's decisions, for transition detection, and the date
    it judged by (scan_state.prior_judged_on), for suppression expiry."""
    try:
        prior_state = read_scan_state(paths.project_scan_state(project))
        if prior_state is None:
            return (), None
        return (decisions_from_scan_state(prior_state, project_name=project),
                prior_judged_on(prior_state))
    except (StateError, ValueError, KeyError, TypeError, AttributeError) as e:
        # Audit B-12: a truncated or hand-mangled file (JSON errors are
        # ValueErrors) must not stop this project's scan, let alone the
        # fleet's; this scan overwrites it.
        # A malformed prior state shouldn't block the scan; log and treat
        # as "no prior" (alerts will be emitted as if first scan).
        log_warning(
            "cve-scan",
            f"ignoring unreadable prior scan state for {project}: {e}",
            paths, project=project,
        )
        return (), None
