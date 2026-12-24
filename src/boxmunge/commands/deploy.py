# SPDX-License-Identifier: Apache-2.0
"""boxmunge prod-deploy <project> — full deployment flow."""

import shlex
import subprocess
import sys
import time
from pathlib import Path

from boxmunge import release_pin
from boxmunge.deploy_meta import build as release_meta, commit_info, owner
from boxmunge.consent_snapshot_client import update as update_consent_snapshot
from boxmunge.admin_startup import warn_unstable_admin
from boxmunge.plugin_name_reuse import print_project_name_reuse_notices
from boxmunge.bind_sources import BindSourceError
from boxmunge.commands import deploy_handover, deploy_storage, identity_deploy
from boxmunge.commands.release_config import (
    decide_release_users, generate_release_config, promote_candidates,
)
from boxmunge.commands.deploy_steps import (
    going_ahead, post_deploy_diagnostics, record_deploy_state, smoke_ok,
    take_pre_deploy_snapshot,
)
from boxmunge.compose import ComposeError
from boxmunge.compose_guard import compose_up_checked
from boxmunge.compose_up_steps import ComposeUpFailed
from boxmunge.commands.quarantine_gate import (
    Clearance, keep_quarantined, lift_after_deploy, production_now, require_unchanged,
)
from boxmunge.compose_resolve import ComposeResolveError
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.dns_preflight import release_ready
from boxmunge.docker import CaddyConfigRejected, caddy_reload, DockerError
from boxmunge.fileutil import project_lock, LockError
from boxmunge.project_identity import register_project_identity
from boxmunge.intake import (
    IntakeError, check_installable, extract_candidate, incoming_workspace,
    report_refusal, validate_release_tree,
)
from boxmunge.lifecycle import refuse_if_blocked
from boxmunge.log import log_operation, log_error
from boxmunge.manifest import load_manifest, ManifestError
from boxmunge.safe_text import clean, line
from boxmunge.paths import BoxPaths
from boxmunge.release import ReleaseStateError, live_ref, previous_dir
from boxmunge.release_target import DeployRefused, production_target
from boxmunge.run_as import RunAsError
from boxmunge.userns.offset import RemapError
from boxmunge.source import (
    SourceError, bundle_ref, consume_bundle, resolve_bundle_source,
)
from boxmunge.state import read_state
from boxmunge.supply_chain.release_digests import ReleaseDigests


def _run_deploy_inner(
    project_name: str,
    paths: BoxPaths,
    ref: str | None = None,
    no_snapshot: bool = False,
    dry_run: bool = False,
    component: str = "deploy",
    *,
    pull: bool = True,
    redeploy: bool = False,
) -> int:
    """Inner deploy logic — caller must hold the project lock. `pull`: build
    with --pull. `redeploy`: deploy the installed bundle release again;
    without it, no new bundle is refused (deploy_no_bundle)."""
    from boxmunge.commands import deploy_no_bundle as no_bundle
    from boxmunge.project_registry import require_ordinary_project
    try:
        require_ordinary_project(project_name, paths)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    project_dir = paths.project_dir(project_name)
    is_new = not (project_dir / "manifest.yml").exists()
    git = not is_new and (project_dir / "repo").exists()
    refused = redeploy and no_bundle.redeploy_problem(project_name, paths, git=git, ref=ref)
    if refused:
        print(f"ERROR: {refused}", file=sys.stderr)
        return 1

    # Git projects have a repo/ dir and check a commit out in place. Bundle
    # projects take a release from the inbox.
    if git:
        going_ahead(paths, dry_run)
        return _deploy_repo(project_name, paths, ref, no_snapshot, dry_run, component, pull)

    missing: SourceError | None = None
    try:
        bundle_path = None if redeploy else resolve_bundle_source(
            project_name, paths, ref=release_pin.bundle_name(ref))
    except SourceError as e:
        bundle_path, missing = None, e
    if bundle_path is not None:
        going_ahead(paths, dry_run)
        return _deploy_bundle(project_name, paths, bundle_path, is_new,
                              no_snapshot, dry_run, component, pull)
    return no_bundle.deploy_without_bundle(
        project_name, paths, missing=missing, is_new=is_new, ref=ref, redeploy=redeploy,
        no_snapshot=no_snapshot, dry_run=dry_run, component=component, pull=pull)


def _deploy_bundle(
    project_name: str, paths: BoxPaths, bundle_path: Path, is_new: bool,
    no_snapshot: bool, dry_run: bool, component: str, pull: bool,
) -> int:
    """Validate a bundle in .releases/incoming/, then install and start it
    inside an install transaction (commands/deploy_tree.py)."""
    from boxmunge.commands.deploy_tree import TreeDeploy, deploy_tree_locked
    new_ref = bundle_ref(bundle_path)
    try:
        with (release_pin.checked_bundle(bundle_path) as checked,
              incoming_workspace(paths, project_name) as workspace):
            tree = extract_candidate(checked, workspace)
            manifest = validate_release_tree(tree, project_name, paths, component)
            check_installable(tree, paths.project_dir(project_name))
            if not release_ready(paths, project_name, manifest, command="prod-deploy"):
                return 1
            if dry_run:
                print(f"[DRY RUN] Bundle {bundle_path.name} is valid")
                print(f"[DRY RUN] Would install it and deploy '{project_name}'")
                return 0
            action = "Creating" if is_new else "Updating"
            print(f"{action} project '{project_name}' from {bundle_path.name}...")

            def installed() -> None:
                register_project_identity(project_name, manifest.get("id", ""), paths)
                consume_bundle(bundle_path, project_name, paths)

            return deploy_tree_locked(project_name, paths, TreeDeploy(
                tree=tree, ref=new_ref, source="bundle", manifest=manifest,
                component=component, no_snapshot=no_snapshot, pull=pull,
                on_installed=installed))
    except IntakeError as e:
        return report_refusal(e)


def redeploy_installed(
    project_name: str,
    paths: BoxPaths,
    ref: str | None,
    no_snapshot: bool,
    dry_run: bool,
    component: str,
    *,
    pull: bool,
) -> int:
    """Validate and start the bundle release already in the project dir.

    `ref` labels the release in deploy state; None keeps the installed
    release's own ref. `pull`: build with --pull. Caller holds the project
    lock.
    """
    project_dir = paths.project_dir(project_name)
    if not project_dir.exists():
        print(f"ERROR: Project not found: {project_dir}", file=sys.stderr)
        return 1
    try:
        manifest = validate_release_tree(project_dir, project_name, paths, component)
        actual_ref = ref or live_ref(paths, project_name)
    except IntakeError as e:
        return report_refusal(e)
    except ReleaseStateError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not release_ready(paths, project_name, manifest, command="prod-deploy"):
        return 1
    if dry_run:
        print(f"[DRY RUN] Would redeploy {project_name} (ref: {actual_ref})")
        return 0
    snapshot_name = take_pre_deploy_snapshot(project_name, paths, manifest, no_snapshot)
    return _start_release(project_name, paths, manifest, actual_ref,
                          snapshot_name, component, pull)


def _deploy_repo(
    project_name: str, paths: BoxPaths, ref: str | None,
    no_snapshot: bool, dry_run: bool, component: str, pull: bool,
) -> int:
    """Fetch origin, resolve the ref (--ref, else the live manifest's) to a
    full SHA, and deploy exactly that commit (commands/git_deploy.py)."""
    from boxmunge.commands.git_deploy import GitDeploy, deploy_git_locked
    from boxmunge.git_slot import GitRefError, fetch, resolve_ref
    from boxmunge.compose_path_hints import print_commit_notices
    from boxmunge.git_target import manifest_at, recorded_target, require_target_files
    from boxmunge.state import StateError
    repo_dir = paths.project_dir(project_name) / "repo"
    try:
        git_target = recorded_target(paths, project_name)
        wanted = ref or load_manifest(paths.project_manifest(project_name)).get("ref", "main")
        print(f"  Fetching {wanted}...")
        fetch(repo_dir)
        sha = resolve_ref(repo_dir, wanted)
        release_pin.check_commit(sha, wanted)
        require_target_files(repo_dir, sha, git_target, wanted)
        print_commit_notices(repo_dir.parent, sha, git_target)
        target = manifest_at(repo_dir, sha, git_target)
    except (ManifestError, GitRefError, StateError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not release_ready(paths, project_name, target, command="prod-deploy"):
        return 1
    if dry_run:
        print(f"[DRY RUN] Would deploy {project_name} at {wanted} ({sha})")
        return 0
    return deploy_git_locked(project_name, paths, GitDeploy(
        sha=sha, source="git", component=component, no_snapshot=no_snapshot, pull=pull))


def _start_release(
    project_name: str,
    paths: BoxPaths,
    manifest: dict,
    actual_ref: str,
    snapshot_name: str | None,
    component: str,
    pull: bool,
) -> int:
    """Run pre-deploy, generate config, start, smoke-test, record.

    The release on disk has already passed validate_release_tree and its
    pre-deploy snapshot (if any) has been taken.
    """
    print(f"Deploying {project_name} (ref: {actual_ref})...")
    try:
        decision = decide_release_users(project_name, paths, manifest, component, pull=pull)
    except (DeployRefused, DockerError) as e:
        print(f"ERROR: {project_name} cannot start as it is; nothing was run or changed "
              f"({production_now(paths, project_name)}). Fix the following and deploy "
              f"again:\n{e}", file=sys.stderr)
        log_error(component, f"Deploy refused before the start: {e}", paths,
                  project=project_name)
        return 1
    rc = run_pre_deploy_hook(project_name, paths, manifest)
    if rc != 0:
        return rc
    configured = False
    try:
        generate_release_config(project_name, paths, manifest, component, decision.users,
                                decision.digests)
        configured = True
        if decision.clearance is not None:
            require_unchanged(paths, decision.clearance)
    except (OSError, ValueError, DeployRefused) as e:
        if configured:   # a failed generate_release_config reverted its own ensure
            identity_deploy.settle(paths, project_name, None)
        print(f"ERROR: {project_name} was not started ({production_now(paths, project_name)})."
              f" Fix the following and deploy again:\n{e}", file=sys.stderr)
        if decision.clearance is not None:
            keep_quarantined(paths, project_name)
        log_error(component, f"Deploy refused before the start: {e}", paths,
                  project=project_name)
        return 1
    try:
        return replace_release(project_name, paths, manifest, actual_ref, snapshot_name,
                               component=component, clearance=decision.clearance,
                               digests=decision.digests, strict=True)
    except NotStarted:
        print(f"ERROR: {project_name} was not started ({production_now(paths, project_name)})."
              f" Fix the cause above and deploy again.", file=sys.stderr)
        return 1


def run_pre_deploy_hook(project_name: str, paths: BoxPaths, manifest: dict) -> int:
    """The manifest's pre-deploy command. Production is not touched yet.

    It runs on the host in the project directory, split into words but with
    no shell, so `&&`, pipes and `$VAR` reach the program as arguments. It
    is project code, so it runs as deploy in the deploy shell's environment,
    also when an operator deploys with sudo (as_deploy).
    """
    from boxmunge.as_deploy import NoDeployUser, run_as_deploy
    from boxmunge.manifest_fields import deploy_problems
    deploy = manifest.get("deploy", {})
    problems = deploy_problems(deploy)
    if problems:  # validated on deploy; a release kept from before may not be
        print(f"  ERROR: {problems[0]}", file=sys.stderr)
        return 1
    pre_deploy = deploy.get("pre_deploy")
    if not pre_deploy:
        return 0
    project_dir = paths.project_dir(project_name)
    if not project_dir.is_dir():
        print(f"  ERROR: Pre-deploy cannot run: the project directory {project_dir} "
              "does not exist.", file=sys.stderr)
        return 1
    print(f"  Running pre-deploy: {line(pre_deploy, 300)}")
    try:
        run_as_deploy(shlex.split(pre_deploy), project_dir, supplementary_groups=True)
    except NoDeployUser as e:
        print(f"  ERROR: Pre-deploy not run: {e}. Create the deploy user (install.sh "
              "does), or deploy as deploy through its shell.", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as e:
        print(f"  ERROR: Pre-deploy failed: {clean(e.stderr or '')}", file=sys.stderr)
        return 1
    except OSError as e:
        reason = "not found" if isinstance(e, FileNotFoundError) else (
            "not executable" if isinstance(e, PermissionError) else e.strerror)
        print(f"  ERROR: Pre-deploy command cannot run: {e.filename}: {reason}. "
              "deploy.pre_deploy runs without a shell, from the project directory: "
              "name an executable on the host's PATH, or a script in the project "
              "(mode 0755) for anything with more than one step.", file=sys.stderr)
        return 1
    return 0


class NotStarted(Exception):
    """replace_release stopped before `compose up` ran: no container changed,
    production runs the release it ran before, and nothing was recorded.
    Its error is printed and logged; the caller leaves its install open."""


def replace_release(project_name: str, paths: BoxPaths, manifest: dict,
                    actual_ref: str, snapshot_name: str | None,
                    component: str = "deploy", txn: str | None = None,
                    replaced_ref: str | None = None,
                    clearance: Clearance | None = None, *,
                    digests: ReleaseDigests, strict: bool = False) -> int:
    """Start the release in production, route it, smoke-test, record.

    From `compose up` on, production runs (or partly runs) this release
    whatever fails afterwards, so the deploy state records it either way:
    the release it replaced becomes the rollback target, paired with the
    snapshot taken before this deploy. Only a first deploy that fails
    records nothing, so a retry is still treated as a first deploy. A start
    refused or failed before the up changed no container: it raises
    NotStarted and records nothing, so the deploy state keeps naming the
    release that runs.

    `txn` is the id of the install transaction this start finishes
    (release_txn), and `replaced_ref` the release it replaced (the
    rollback target; see record_deploy_state). `clearance` is the scan
    that lets a CVE-quarantined project's release start (quarantine_gate);
    its successful deploy lifts the quarantine. `digests` are what its
    overlay runs: recording the release approves them (`how=promote` for a
    promote, else `deploy`; never held by the cooldown). `strict` (deploy and
    promote, not rollback): its start refuses what an installed release is
    only alerted for (compose_guard.check_start).
    """
    if clearance is None and is_quarantined(project_name, paths):
        print(f"ERROR: {project_name} is CVE-quarantined and the images of {actual_ref} "
              f"were not scanned; nothing was started.", file=sys.stderr)
        identity_deploy.settle(paths, project_name, None)
        raise NotStarted(f"the images of {actual_ref} were not scanned")
    started_at = time.monotonic()
    info = commit_info(paths, project_name, actual_ref, component)
    first_deploy = "current_ref" not in read_state(paths.project_deploy_state(project_name))
    if first_deploy:
        print_project_name_reuse_notices(paths, project_name)
    handover = deploy_handover.pending(paths, project_name)
    try:
        started = _start(project_name, paths, component, txn, strict)
    except NotStarted:
        if handover:
            deploy_handover.not_started(project_name)
        if clearance is not None:
            keep_quarantined(paths, project_name)
        identity_deploy.settle(paths, project_name, None)   # nothing recorded: revert now
        raise
    if handover and started:
        deploy_handover.end(paths, project_name, manifest, component)
    elif handover:
        deploy_handover.failed_start(paths, project_name, component)
    rc = 1
    try:
        if started:
            rc = _verify(project_name, paths, manifest, component, txn, clearance, actual_ref)
    finally:
        if rc == 0 or not first_deploy:
            record_deploy_state(paths, project_name, actual_ref, snapshot_name, replaced_ref,
                                digests=digests, component=component,
                                meta=release_meta(component, rc, started_at, info))
            update_consent_snapshot(paths, "publish", project_name)
        else:   # a failed first deploy records nothing, so settle never ran: revert now
            identity_deploy.settle(paths, project_name, None)
    if rc != 0:
        if clearance is not None:
            keep_quarantined(paths, project_name)
        return rc

    warn_unstable_admin(project_name, manifest)
    log_operation("deploy", f"Deploy completed ref={actual_ref}", paths,
                  project=project_name, detail={"ref": actual_ref})
    print(f"{project_name}: deployed successfully (ref: {actual_ref})")

    from boxmunge.webhooks import webhook_safe
    webhook_safe("deploy", project_name, paths, details={"ref": actual_ref})
    return 0


def _start(project_name: str, paths: BoxPaths, component: str, txn: str | None,
           strict: bool) -> bool:
    """Start the containers. True: started; False: `compose up` ran and
    failed (production may partly run the release). Raises NotStarted for
    anything before the up."""
    print("  Starting containers...")
    try:
        promote_candidates(paths, project_name)
        deploy_storage.prepare_storage(paths, production_target(paths, project_name))
        # generate_release_config built and pulled every image the users were
        # decided from (and a quarantine's fix scanned); the start pulls and
        # builds nothing.
        compose_up_checked(paths, project_name, component=component,
                           compose_files=["compose.yml", "compose.boxmunge.yml"],
                           record=True, deploying=True, switching=True, txn=txn,
                           strict=strict)
    except ComposeUpFailed as e:
        print(f"  ERROR: {e}", file=sys.stderr)
        log_error("deploy", f"Deploy failed: container start: {e}", paths, project=project_name)
        return False
    except (DockerError, BindSourceError, RunAsError, ComposeResolveError, RemapError,
            ComposeError, OSError) as e:
        print(f"  ERROR: {e}", file=sys.stderr)
        log_error("deploy", f"Deploy stopped before the container start: {e}", paths,
                  project=project_name)
        raise NotStarted(str(e)) from e
    return True


def _verify(project_name: str, paths: BoxPaths, manifest: dict, component: str,
            txn: str | None, clearance: Clearance | None, ref: str) -> int:
    project_dir = paths.project_dir(project_name)
    compose_files = ["compose.yml", "compose.boxmunge.yml"]
    post_deploy_diagnostics(project_name, paths, project_dir, manifest)

    print("  Reloading Caddy...")
    try:
        caddy_reload(paths.caddy, paths.state)
    except CaddyConfigRejected as e:
        return _caddy_rejected(project_name, paths, e)
    except DockerError as e:
        print(f"  WARN: Caddy reload failed: {e}")

    if not smoke_ok(project_name, paths, project_dir, manifest, compose_files):
        return 1
    if clearance is not None:
        return lift_after_deploy(paths, project_name, ref, clearance, txn=txn,
                                 component=component)
    return 0


def _caddy_rejected(project_name: str, paths: BoxPaths,
                    error: CaddyConfigRejected) -> int:
    """Caddy refused the new site config: fail, and say where things stand."""
    site = paths.project_caddy_site(project_name).name
    restored = ", ".join(error.restored) or "(nothing journaled)"
    print(f"ERROR: Caddy rejected the new site config ({site}); the previous "
          f"routing was restored for: {restored}.", file=sys.stderr)
    print(f"  The new release's containers are running behind the previous "
          f"routing. Fix the site config and deploy again"
          + (f", or run 'rollback {project_name}' to return to the previous "
             f"release." if _has_rollback_target(paths, project_name)
             and not is_quarantined(project_name, paths) else "."),
          file=sys.stderr)
    if error.refused:
        print(f"ERROR: some site files were not restored: {error.refused}",
              file=sys.stderr)
    log_error("deploy", f"Caddy rejected {site}; previous routing restored for: "
              f"{restored}" + (f"; refused: {error.refused}" if error.refused else ""),
              paths, project=project_name)
    return 1


def _has_rollback_target(paths: BoxPaths, project_name: str) -> bool:
    if (paths.project_dir(project_name) / "repo").exists():
        return bool(read_state(paths.project_deploy_state(project_name)).get("history"))
    return previous_dir(paths, project_name).is_dir()


def deploy_eligible(project_name: str, paths: BoxPaths) -> bool:
    """Checked by every deploy core under the project lock, immediately
    before anything changes. Prints why and returns False if not."""
    if refuse_if_blocked(project_name, paths, ships_fix=True):
        return False
    from boxmunge.project_registry import is_registered
    if not is_registered(project_name, paths):
        print(f"ERROR: Project '{project_name}' is not registered on this server. "
              f"Run: project-add {project_name}", file=sys.stderr)
        return False
    return True


def deploy_locked(
    project_name: str,
    paths: BoxPaths,
    ref: str | None = None,
    no_snapshot: bool = False,
    dry_run: bool = False,
    component: str = "deploy",
    *,
    pull: bool = True,
    redeploy: bool = False,
) -> int:
    """The deploy core. Caller holds the project lock; never takes it.

    `component` labels log entries for the CLI verb that asked (promote,
    rollback).
    """
    if not release_pin.holds(paths, project_name, "prod-deploy", redeploy=redeploy):
        return 1
    if not deploy_eligible(project_name, paths):
        return 1
    return _run_deploy_inner(
        project_name, paths, ref, no_snapshot, dry_run, component=component,
        pull=pull, redeploy=redeploy,
    )


def run_deploy(
    project_name: str,
    paths: BoxPaths,
    ref: str | None = None,
    no_snapshot: bool = False,
    dry_run: bool = False,
    *,
    pull: bool = True,
    redeploy: bool = False,
) -> int:
    """prod-deploy: take the project lock and deploy. Returns 0 on success,
    1 on failure, 3 for a compose hardening rejection."""
    try:
        with project_lock(project_name, paths):
            return deploy_locked(project_name, paths, ref, no_snapshot, dry_run,
                                 pull=pull, redeploy=redeploy)
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def cmd_deploy(args: list[str]) -> None:
    """CLI entry point for prod-deploy command."""
    from boxmunge.commands.argv import parse_args, require_project_name, usage_error
    from boxmunge.commands.kev_acceptance import ACCEPT_FLAG, prod_deploy_acceptance
    from boxmunge.commands import security_regression_guard as guard
    from boxmunge.dns_preflight import FLAG as DNS_PENDING, dns_pending
    others = {"--no-snapshot", "--dry-run", "--no-pull", "--redeploy", ACCEPT_FLAG,
              guard.OVERRIDE_FLAG, DNS_PENDING}
    parsed = parse_args("prod-deploy", args, flags=others | {"--abandon"},
                        options={"--ref", guard.REASON_OPTION}, min_positional=1, max_positional=1)
    project = require_project_name("prod-deploy", parsed.positional[0], paths=BoxPaths())
    if parsed.has("--abandon"):
        if parsed.options or any(parsed.has(f) for f in others):
            usage_error("prod-deploy", "--abandon takes no other options")
        from boxmunge.commands import install_abandon
        with release_pin.from_environment("prod-deploy", project):
            # No pin is ever made for --abandon, so any pin refuses it.
            if not release_pin.holds(BoxPaths(), project, "prod-deploy --abandon"):
                sys.exit(1)
            sys.exit(install_abandon.run_abandon(project, BoxPaths()))
    paths, reason = BoxPaths(), guard.override_reason("prod-deploy", parsed)
    with (release_pin.from_environment("prod-deploy", project),
          owner(), dns_pending(parsed.has(DNS_PENDING)),
          prod_deploy_acceptance(paths, project, parsed.has(ACCEPT_FLAG)),
          guard.regression_override(paths, project, reason)):
        sys.exit(run_deploy(project, paths, ref=parsed.get("--ref"),
                            no_snapshot=parsed.has("--no-snapshot"),
                            dry_run=parsed.has("--dry-run"), pull=not parsed.has("--no-pull"),
                            redeploy=parsed.has("--redeploy")))
