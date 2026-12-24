"""boxmunge stage <project> — stage a release in its own tree beside production.

The staged release lives in <project>/.releases/staged/ (staged_release)
and staging runs from there; production's project dir, overlay, release
bookkeeping and data are never written (only read, and production is
briefly stopped for a copy_data stage). A failure after the swap tears the
whole stage down (D16).

stage_locked runs the spec's steps as named functions, in order:
_eligible, _clear_leftovers, _intake_bundle or _intake_git (each ends in
_build_slot), _retire_previous, _swap, bring_up_staging, _mark_ready,
_announce. A git project's ref is resolved to a full SHA now and that
commit is checked out in the slot's own clone (git_slot); promote deploys
exactly that SHA.
"""
from __future__ import annotations

import hashlib
import os
import sys
from typing import TYPE_CHECKING, Any

from boxmunge import release_pin
from boxmunge.fs_tree import mkdir_nofollow
from boxmunge.commands.unstage_cmd import teardown_staging_locked
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.dns_preflight import release_ready
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import LockError, discard_dir, durable_rename_dir, project_lock
from boxmunge.compose_path_hints import print_commit_notices
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.git_slot import GitRefError, fetch, materialise, resolve_ref
from boxmunge.git_target import recorded_target, require_target_files
from boxmunge.project_identity import register_project_identity
from boxmunge.intake import (
    IntakeError, check_installable, extract_candidate, incoming_workspace,
    report_refusal, validate_release_tree,
)
from boxmunge.lifecycle import refuse_if_blocked
from boxmunge.log import log_error, log_operation
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.production_stopped import start_again
from boxmunge.project_registry import is_registered
from boxmunge.release_txn import refuse_if_install_open
from boxmunge.source import SourceError, bundle_ref, consume_bundle, resolve_bundle_source
from boxmunge.stage_slot import build_slot, retire_previous_staging
from boxmunge.staged_release import (
    SlotError, StagedRelease, building_dir, load_slot, load_slot_digests, new_meta,
    release_dir, slot_dir, swap_in, sweep_debris, update_meta,
)
from boxmunge.state import StateError
from boxmunge.staging_bringup import STORAGE_ERRORS, bring_up_staging
from boxmunge.staging_access import FLAG as PUBLIC_STAGING
from boxmunge.staging_access import StagingAccess, StagingAccessError, staging_access
from boxmunge.staging_copies import slot_made
from boxmunge.staging_prepare import precheck_candidate

if TYPE_CHECKING:
    from pathlib import Path

    from boxmunge.paths import BoxPaths


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    # inbox/ is deploy-writable: no link followed, no FIFO waited on
    with os.fdopen(open_regular_nofollow(path, os.O_RDONLY), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _eligible(project: str, paths: BoxPaths) -> bool:
    """Step 1, under the lock: not blocked, registered, no open install."""
    from boxmunge.project_registry import require_ordinary_project
    try:
        require_ordinary_project(project, paths)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return False
    if refuse_if_blocked(project, paths, ships_fix=True, staging=True):
        return False
    if not is_registered(project, paths):
        print(f"ERROR: Project '{project}' is not registered on this server. "
              f"Run: project-add {project}", file=sys.stderr)
        return False
    # An open install owns the project dir until it closes; a stage now
    # would retire a slot a staged install may need, or stage over a
    # release that is half installed.
    return not refuse_if_install_open(paths, project, component="stage")


def _clear_leftovers(project: str, paths: BoxPaths) -> bool:
    """Crash debris goes, and production runs again if a crashed copy left
    it stopped, before anything else is decided. A previous slot whose
    record cannot be read is replaced by this stage (_retire_previous says
    so); stage again is the remedy promote names for it."""
    try:
        sweep_debris(paths, project)
        if _readable_slot(paths, project):
            start_again(paths, project, component="stage", alert=True)
    except (OSError, SlotError, DockerError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return False
    return True


def _readable_slot(paths: BoxPaths, project: str) -> bool:
    try:
        load_slot(paths, project)
    except SlotError:
        return False
    return True


def _build_slot(project: str, paths: BoxPaths, tree: Path, manifest: dict[str, Any],
                meta: StagedRelease) -> bool:
    """Step 3: move the validated tree into staged.building and complete the
    slot there. On failure nothing remains of it."""
    building = building_dir(paths, project)
    try:
        mkdir_nofollow(building)
        durable_rename_dir(tree, release_dir(building))
        build_slot(paths, project, manifest, meta)
    except STORAGE_ERRORS as e:
        print(f"ERROR: Building the staged release failed: {e}", file=sys.stderr)
        log_error("stage", f"Building the staged release failed: {e}", paths,
                  project=project)
        _discard_building(project, paths, building)
        return False
    return True


def _discard_building(project: str, paths: BoxPaths, building: Path) -> None:
    """The failed build's half-made slot goes; if that fails too, both
    errors are said and the next stage (or deploy) sweeps it."""
    try:
        discard_dir(building)
    except OSError as e:
        print(f"ERROR: Removing the half-built {building} failed too: {e}. Production and "
              f"any staged release were not changed; the next 'stage {project}' removes "
              f"it.", file=sys.stderr)
        log_error("stage", f"Removing the half-built staged release failed: {e}", paths,
                  project=project)
        return
    print("Nothing was changed.", file=sys.stderr)


def _intake_bundle(project: str, paths: BoxPaths, ref: str | None,
                   dry_run: bool) -> tuple[dict[str, Any], Path] | int:
    """Step 2: validate the inbox bundle in .releases/incoming/ and prove its
    staging apart from production, then build the slot from it. Returns
    (manifest, bundle path) or an exit code."""
    try:
        bundle_path = resolve_bundle_source(project, paths, ref=release_pin.bundle_name(ref))
    except SourceError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    project_dir = paths.project_dir(project)
    try:
        with (release_pin.checked_bundle(bundle_path) as checked,
              incoming_workspace(paths, project) as workspace):
            tree = extract_candidate(checked, workspace)
            manifest = validate_release_tree(tree, project, paths, "stage", staging=True)
            check_installable(tree, project_dir)
            if not _precheck(project, paths, manifest, tree, workspace):
                return 1
            if dry_run:
                print(f"[DRY RUN] Would stage '{project}'")
                return 0
            # The copies the slot being replaced made stay staging's.
            meta = new_meta("bundle", bundle_ref(bundle_path), _sha256(checked),
                            made=slot_made(paths, project))
            if not _build_slot(project, paths, tree, manifest, meta):
                return 1
    except IntakeError as e:
        return report_refusal(e)
    return manifest, bundle_path


def _intake_git(project: str, paths: BoxPaths, ref: str | None,
                dry_run: bool) -> tuple[dict[str, Any], None] | int:
    """Step 2 for a git project: fetch, resolve the ref (--ref, else the
    production manifest's) to a full SHA now, and check that commit out in
    a clone of its own in .releases/incoming/; then prove its staging apart
    from production and build the slot from it. Production's checkout and
    HEAD are never touched."""
    project_dir = paths.project_dir(project)
    try:
        target = recorded_target(paths, project)
        wanted = ref or load_manifest(paths.project_manifest(project)).get("ref", "main")
        print(f"  Fetching {wanted}...")
        fetch(project_dir / "repo")
        sha = resolve_ref(project_dir / "repo", wanted)
        release_pin.check_commit(sha, wanted)
        require_target_files(project_dir / "repo", sha, target, wanted)
        print_commit_notices(project_dir, sha, target)
        with incoming_workspace(paths, project) as workspace:
            tree = workspace / "release"
            mkdir_nofollow(tree)
            warnings = materialise(project_dir, sha, tree, target=target,
                                   made=slot_made(paths, project))
            manifest = validate_release_tree(tree, project, paths, "stage", staging=True)
            if not _precheck(project, paths, manifest, tree, workspace):
                return 1
            for warning in warnings:
                print(f"  WARN: {warning}")
            if dry_run:
                print(f"[DRY RUN] Would stage '{project}' at {sha}")
                return 0
            if not _build_slot(project, paths, tree, manifest, new_meta("git", sha, None)):
                return 1
    except IntakeError as e:
        return report_refusal(e)
    except (GitRefError, ManifestError, ReleaseStateError, StateError, OSError) as e:
        print(f"ERROR: {e}\nNothing was changed.", file=sys.stderr)
        log_error("stage", f"Stage refused: {e}", paths, project=project)
        return 1
    return manifest, None


def _precheck(project: str, paths: BoxPaths, manifest: dict[str, Any], tree: Path,
              workspace: Path) -> bool:
    try:
        precheck_candidate(paths, project, manifest, tree, workspace)
    except STORAGE_ERRORS as e:
        print(f"ERROR: {e}\nNothing was changed.", file=sys.stderr)
        log_error("stage", f"Stage refused: {e}", paths, project=project)
        return False
    return release_ready(paths, project, manifest, command="stage", staging=True)


def _retire_previous(project: str, paths: BoxPaths) -> bool:
    """Step 4. On failure the new slot is dropped and the old one stays
    `starting`: nothing is promotable and unstage cleans up."""
    try:
        retire_previous_staging(paths, project)
    except (DockerError, OSError, SlotError) as e:
        discard_dir(building_dir(paths, project))
        print(f"ERROR: Stopping the previous staging failed: {e}. The new release was not "
              f"staged; 'unstage {project}' removes the previous one.", file=sys.stderr)
        log_error("stage", f"Stopping the previous staging failed: {e}", paths,
                  project=project)
        return False
    return True


def _decide_access(project: str, paths: BoxPaths, public_staging: bool,
                   ) -> StagingAccess | None:
    """Staging's protection, decided before anything changes, or None with
    why it must not be staged as it is."""
    try:
        return staging_access(paths, project, public_staging=public_staging)
    except StagingAccessError as e:
        print(f"ERROR: {e}\nNothing was changed.", file=sys.stderr)
        log_error("stage", f"Stage refused: {e}", paths, project=project)
        return None


def stage_locked(project: str, paths: BoxPaths, ref: str | None = None,
                 dry_run: bool = False, pull: bool = True,
                 public_staging: bool = False) -> int:
    """The stage core. Caller holds the project lock; never takes it. A dry
    run changes nothing, so it leaves crash debris and a stopped production
    for the real stage (or the health tick) to clear. `pull`: build with
    --pull, so the stage tests the base images' current digests."""
    if not release_pin.holds(paths, project, "stage") or not _eligible(project, paths):
        return 1
    access = _decide_access(project, paths, public_staging)
    if access is None:
        return 1
    if not dry_run and not _clear_leftovers(project, paths):
        return 1
    git = (paths.project_dir(project) / "repo").exists()
    candidate = (_intake_git if git else _intake_bundle)(project, paths, ref, dry_run)
    if isinstance(candidate, int):
        return candidate
    manifest, bundle_path = candidate
    if not _retire_previous(project, paths):
        return 1
    # From the swap on, any failure tears the whole stage down (D16).
    ready: StagedRelease | None = None
    try:
        rc = (bring_up_staging(paths, project, manifest, pull=pull, access=access)
              if _swap(project, paths) else 1)
        if rc == 0:
            ready = _mark_ready(project, paths)
            rc = 0 if ready else 1
    finally:
        if not ready:
            print("  Stage failed; cleaning up...")
            if teardown_staging_locked(project, paths, component="stage"):
                print(f"  Staging for '{project}' cleaned up.")
            else:
                print(f"ERROR: Cleanup after the failed stage was incomplete; "
                      f"run 'unstage {project}'.", file=sys.stderr)
    if ready:
        _announce(project, paths, ready, manifest, bundle_path, access)
    return rc


def _swap(project: str, paths: BoxPaths) -> bool:
    """Step 5: staged.building becomes the slot."""
    try:
        swap_in(paths, project)
    except OSError as e:
        print(f"ERROR: Putting the staged release in place failed: {e}", file=sys.stderr)
        log_error("stage", f"Swapping in the staged release failed: {e}", paths,
                  project=project)
        return False
    return True


def _mark_ready(project: str, paths: BoxPaths) -> StagedRelease | None:
    """Step 7: the stage completed; only now can promote deploy it, and
    only with the digests staging ran recorded in the slot (promote runs
    exactly those). Returns the record as written, or None."""
    try:
        meta = load_slot(paths, project)
        if meta is None:
            raise SlotError(f"the staged slot of '{project}' is gone")
        load_slot_digests(slot_dir(paths, project))
        return update_meta(paths, project, meta, state="ready")
    except (OSError, SlotError, StateError) as e:
        print(f"ERROR: Recording the stage as ready failed: {e}", file=sys.stderr)
        log_error("stage", f"Recording the stage as ready failed: {e}", paths,
                  project=project)
        return None


def _gated_paths(manifest: dict[str, Any]) -> tuple[str, ...]:
    """The routes the generated staging site gates (the same gate as production's)."""
    from boxmunge.identity.caddy_gate import spec_of
    spec = spec_of(manifest)
    return tuple(dict.fromkeys(g.path for g in spec.gated)) if spec is not None else ()


def _announce(project: str, paths: BoxPaths, meta: StagedRelease, manifest: dict[str, Any],
              bundle_path: Path | None, access: StagingAccess) -> None:
    register_project_identity(project, manifest.get("id", ""), paths)
    if bundle_path is not None:
        consume_bundle(bundle_path, project, paths)
    print("  Staged at:")
    for host in manifest.get("hosts", []):
        print(f"    https://staging.{host}")
    print(f"  Staging is {access.describe(_gated_paths(manifest))}.")
    print(f"  Run 'promote {project}' to go live, or 'unstage {project}' to tear down.")
    log_operation("stage", f"Staged {meta.ref}", paths, project=project,
                  detail={"ref": meta.ref, "id": meta.id})
    from boxmunge.webhooks import webhook_safe
    webhook_safe("stage", project, paths, details={"ref": meta.ref, "id": meta.id})


def run_stage(project_name: str, paths: BoxPaths, ref: str | None = None,
              dry_run: bool = False, pull: bool = True, public_staging: bool = False) -> int:
    """stage: take the project lock and stage. Returns 0 on success, 1 on failure."""
    try:
        with project_lock(project_name, paths):
            return stage_locked(project_name, paths, ref, dry_run, pull, public_staging)
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def cmd_stage(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name
    from boxmunge.commands.security_regression_guard import (
        OVERRIDE_FLAG, REASON_OPTION, override_reason, regression_override,
    )
    from boxmunge.dns_preflight import FLAG as DNS_PENDING, dns_pending
    from boxmunge.paths import BoxPaths
    parsed = parse_args(
        "stage", args, flags={"--dry-run", "--no-pull", OVERRIDE_FLAG, DNS_PENDING, PUBLIC_STAGING},
        options={"--ref", REASON_OPTION}, min_positional=1, max_positional=1,
    )
    project = require_project_name("stage", parsed.positional[0], paths=BoxPaths())
    paths = BoxPaths()
    with (release_pin.from_environment("stage", project),
          dns_pending(parsed.has(DNS_PENDING)),
          regression_override(paths, project, override_reason("stage", parsed))):
        sys.exit(run_stage(project, paths, ref=parsed.get("--ref"),
                           dry_run=parsed.has("--dry-run"), pull=not parsed.has("--no-pull"),
                           public_staging=parsed.has(PUBLIC_STAGING)))
