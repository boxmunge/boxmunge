# SPDX-License-Identifier: Apache-2.0
"""Between installing a release and starting it: its users, then its configs.

decide_release_users builds the release from a scratch overlay whose built
images carry a candidate tag, so production's image names and files stay
as they were until the switch, whatever is refused or fails before it; it
resolves the digests the release runs (rendered into that overlay before
the build, so the build runs on the bases it resolved), decides and checks
every service's user (deploy_images) and records nothing. Every release's images are scanned there too, before the hook: for
a known-exploited CVE (security_regression_guard), then, for a
CVE-quarantined project, by its gate (quarantine_gate); so a refusal leaves
its install abandonable.
generate_release_config records the users, ensures any admin keys and the
project's identity (commands/identity_deploy), then writes
the Caddy site and overlay with those users and digests; the switch approves the digests
(deploy_steps.record_deploy_state). promote_candidates, at the
switch, moves the built names onto the candidates the users were decided
from, just before the start, which does not build.
"""
from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from boxmunge import docker_containers, user_drift
from boxmunge.bind_sources import BindSourceError
from boxmunge.caddy import prepare_caddy_config
from boxmunge.commands import deploy_images, identity_deploy, security_regression_guard
from boxmunge.commands.deploy_images import CANDIDATE, candidate_name
from boxmunge.commands.quarantine_gate import Clearance, QuarantineRefused, clear_release
from boxmunge.commands.security_regression_guard import SecurityRegressionRefused
from boxmunge.compose import (
    ComposeError, load_user_compose, prepare_compose_override, render_compose_override,
)
from boxmunge.compose_images import BUILT_IMAGE_HOST, built_image_name
from boxmunge.compose_resolve import ComposeResolveError
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.docker_run import DockerError, run as _run
from boxmunge.pause import awaiting_deploy, is_paused
from boxmunge.paths import BoxPaths
from boxmunge.release_target import DeployRefused, production_target
from boxmunge.run_as import RunAsError, ServiceUser
from boxmunge.supply_chain.release_digests import ReleaseDigests

# The scratch overlay before the release's digests are resolved: only the
# pull and the read of its model use it, and they want the tags it names.
_UNRESOLVED: dict[str, dict] = {"digests": {}, "bases": {}}


def _built(user_compose: dict[str, Any], project: str) -> list[str]:
    services = user_compose.get("services") or {}
    return sorted(built_image_name(project, n) for n, s in services.items()
                  if isinstance(s, dict) and s.get("build") is not None)


def _candidate_overlay(text: str, user_compose: dict[str, Any], project: str) -> str:
    doc = yaml.safe_load(text)
    for name, svc in (doc.get("services") or {}).items():
        if svc.get("image") in _built(user_compose, project):
            svc["image"] = candidate_name(project, name)
    return yaml.safe_dump(doc, sort_keys=False)


def _render_scratch(paths: BoxPaths, manifest: dict, user_compose: dict[str, Any],
                    overlay: Path, approvals: dict[str, Any], *,
                    users: dict[str, ServiceUser] | None = None) -> None:
    """The release's overlay, with candidate names and `approvals` (its
    digests and bases), into the scratch file its build reads. Until
    `users` are decided, emit no user override. Host admin mounts are added
    only by the final release render after app-key setup."""
    # Build and scan without host-only mounts; the final release render checks
    # the binding after root has ensured it from the recorded user decision.
    scratch_manifest = {key: value for key, value in manifest.items() if key != "admin"}
    if "admin" in manifest:
        print("  Admin socket UID/GID check deferred: scratch render before app key setup.")
    overlay.write_text(_candidate_overlay(
        render_compose_override(paths, scratch_manifest, user_compose, users=users, installing=True,
                                users_unresolved=users is None, **approvals),
        user_compose, manifest["project"]))


@dataclass(frozen=True)
class ReleaseDecision:
    users: dict[str, ServiceUser]
    # What the release runs: rendered into its overlay, approved at its switch.
    digests: ReleaseDigests
    # Set when the project is CVE-quarantined: the release's images were
    # scanned clean, and its deploy lifts the quarantine (quarantine_gate).
    clearance: Clearance | None = None


def decide_release_users(project_name: str, paths: BoxPaths, manifest: dict,
                         component: str, previous: dict | None = None, *,
                         pull: bool, carry_record: bool = False,
                         recorded: ReleaseDigests | None = None) -> ReleaseDecision:
    """Build the release installed in the project dir under candidate tags,
    on the digests it resolved for it (deploy_images.prepare_release_users),
    and decide and check who each service runs as; nothing is recorded.
    The release's images are then scanned by the deploy guard and, for a
    quarantined project, its gate; its candidates are removed if either
    refuses it. `previous` is the manifest the install
    replaced (quarantine_gate.manifest_in_force). `pull`: build with
    --pull (commands/deploy_build). `carry_record`: the
    release may predate its services' declarations (a rollback), so the users
    record stands where it does not say, and a project no deploy has
    decided users for only builds (deploy_images.prepare_release_users).
    `recorded`: the digests the release recorded (a staged slot's, a
    rollback target's), run exactly, never resolved again.
    Raises DeployRefused (SecurityRegressionRefused, QuarantineRefused) or
    DockerError."""
    print("  Building images and deciding who each service runs as...")
    remove_candidates(project_name)
    try:
        user_compose = load_user_compose(paths.project_dir(project_name) / "compose.yml",
                                         project_name)
        with tempfile.TemporaryDirectory(prefix="boxmunge-users-") as scratch:
            overlay = Path(scratch) / "compose.boxmunge.yml"
            _render_scratch(paths, manifest, user_compose, overlay, _UNRESOLVED)
            target = production_target(paths, project_name, overlay)
            prep = deploy_images.prepare_release_users(
                paths, target, manifest,
                component=component, pull=pull, rollback=carry_record,
                render=lambda digests: _render_scratch(paths, manifest, user_compose, overlay,
                                                       digests.overlay()),
                refetch=user_drift.held_back(paths, project_name), recorded=recorded)
            _render_scratch(paths, manifest, user_compose, overlay, prep.digests.overlay(),
                            users=prep.users)
            try:
                security_regression_guard.guard_release(paths, target, manifest)
                if not is_quarantined(project_name, paths):
                    return ReleaseDecision(prep.users, prep.digests)
                return ReleaseDecision(prep.users, prep.digests,
                                       clear_release(paths, target, manifest, previous))
            except (SecurityRegressionRefused, QuarantineRefused) as refused:
                try:
                    remove_candidates(project_name)
                except DockerError as e:
                    raise refused.with_extra(f"Removing its candidate images failed "
                                             f"too: {e}") from e
                raise
    except (RunAsError, ComposeResolveError, ComposeError, BindSourceError) as e:
        raise DeployRefused([str(e)]) from e


_UNREADABLE = object()


def _restore_record(paths, project: str, previous, failure: BaseException) -> None:
    """Put the users record back as it was (None: there was none). A record
    that could not be read before is left as the new, valid one. A failed
    restore is added to the refusal being raised, never replacing it."""
    if previous is _UNREADABLE:
        return
    from boxmunge.fileutil import durable_unlink
    from boxmunge.run_as import write_users
    try:
        if previous is not None:
            write_users(paths, project, previous)
        else:
            try:
                durable_unlink(paths.project_users_record(project))
            except FileNotFoundError:
                pass
    except OSError as exc:
        note = f"and the previous users record could not be restored: {exc}"
        if isinstance(failure, DeployRefused):
            failure.problems[-1] = f"{failure.problems[-1]} {note}"
            failure.args = ("\n".join(f"- {p}" for p in failure.problems),)
        else:
            print(f"  WARNING: {note}", file=sys.stderr)


def generate_release_config(project_name: str, paths: BoxPaths, manifest: dict,
                            component: str, users: dict[str, ServiceUser],
                            digests: ReleaseDigests) -> None:
    """Write the release's Caddy site and compose overlay (not yet live)
    with `users`, its `digests` and none of the replaced release's image
    pins. Record users and ensure app keys before writing configs (the switch
    approves the digests). A paused project awaiting this deploy keeps its
    maintenance site until its start has run. Raises OSError, ValueError or
    DeployRefused."""
    from boxmunge.reserved_hosts import refusal, release_hosts
    reserved = refusal(paths, project_name, release_hosts(manifest))
    if reserved is not None:
        # Every path that prepares a release (deploy, promote, rollback) ends here.
        raise ValueError(reserved)
    paused = is_paused(project_name, paths)
    if paused and not awaiting_deploy(project_name, paths):
        raise ValueError(f"{project_name} is paused and its pause was not handed to a "
                         f"deploy (resume --no-start); nothing may prepare a release")
    # The record is live state, not part of an abandonable transaction: if
    # anything after it fails, the running release's records must still agree.
    # A record deploy could not read is simply replaced, as it always was.
    from boxmunge.run_as import read_users
    try:
        previous = (read_users(paths, project_name)
                    if os.path.lexists(paths.project_users_record(project_name)) else None)
    except RunAsError:
        previous = _UNREADABLE
    ensured = False
    try:
        deploy_images.record_release_users(paths, production_target(paths, project_name),
                                           manifest, users, component=component)
        if "admin" in manifest:
            from boxmunge.admin_manifest import contract
            from boxmunge.app_keys_client import ensure
            owner = users.get(contract(manifest)["service"])
            ensure(paths, project_name, owner.owner_ids() if owner else None)
        # Identity before Caddy: a failed ensure fails the deploy with no site written.
        ensured = identity_deploy.before_caddy(paths, project_name, manifest, component)
        if paused:
            print("  Caddy config: the maintenance page stays until the containers start.")
        else:
            print("  Generating Caddy config...")
            prepare_caddy_config(paths, manifest)
        print("  Generating compose overlay...")
        prepare_compose_override(paths, manifest, component=component, users=users,
                                 installing=True, **digests.overlay())
    except BaseException as failure:
        if ensured:
            identity_deploy.revert_after(paths, project_name, failure)
        _restore_record(paths, project_name, previous, failure)
        raise


def promote_candidates(paths: BoxPaths, project_name: str) -> None:
    """Give the real names to the candidates the users were decided from:
    each built image, and each held-back registry image pulled again (a
    rerun after a crash finds them moved already). The services pulled
    again, and any no longer in the release, are no longer held back; a
    held-back service this release did not pull again (it runs its
    recorded digest) stays held back for the next deploy. Raises
    DockerError, ComposeError or RunAsError (the held-back record cannot
    be read)."""
    user_compose = load_user_compose(paths.project_dir(project_name) / "compose.yml",
                                     project_name)
    services = user_compose.get("services") or {}
    held = user_drift.held_back(paths, project_name)
    moved: set[str] = set()
    for svc, spec in sorted(services.items()):
        if not isinstance(spec, dict):
            continue
        name = (built_image_name(project_name, svc) if spec.get("build") is not None
                else spec.get("image"))
        candidate = candidate_name(project_name, svc)
        if not isinstance(name, str) or docker_containers.local_image(candidate) is None:
            continue
        _run(["docker", "tag", candidate, name], capture=True)
        _run(["docker", "image", "rm", candidate], capture=True)
        moved.add(svc)
    user_drift.clear(paths, project_name, frozenset((held - set(services)) | moved))


def remove_candidates(project_name: str) -> None:
    """Drop the candidates a refused, abandoned or interrupted install of
    this project left (this project's names only). Raises DockerError."""
    listed = _run(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}",
                   "--filter", f"reference={BUILT_IMAGE_HOST}/{project_name}/*:{CANDIDATE}"],
                  capture=True).stdout.split()
    if listed:
        _run(["docker", "image", "rm", *listed], capture=True)
