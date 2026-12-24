# SPDX-License-Identifier: Apache-2.0
"""Individual deploy steps: snapshot, diagnostics, smoke, state."""

import sys
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.commands import identity_deploy
from boxmunge.cve.autofix_record import (
    clear_autofixing, clear_failed, clear_records, remove_queue_entry,
)
from boxmunge.image_pins import forget_pins
from boxmunge.log import log_error, log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.pause import is_paused
from boxmunge.paths import BoxPaths
from boxmunge.probation import clear_probation_if_active
from boxmunge.signer_client import SignerError
from boxmunge.pending_snapshot import KEY as PENDING_SNAPSHOT, age, pending_for_live
from boxmunge.first_deployed import first_deployed_value
from boxmunge.state import StateError, read_state, write_state
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.release_digests import RUNTIME_BASES, ReleaseDigests, record_release
from boxmunge.supply_chain.release_record import digests_doc, parse_digests, was_running


def record_deploy_state(
    paths: BoxPaths,
    project_name: str,
    ref: str,
    snapshot: str | None,
    replaced_ref: str | None = None,
    *,
    digests: ReleaseDigests,
    component: str,
    meta: dict | None = None,
) -> None:
    """Record a deploy in the state file, pushing previous to history, and
    approve the `digests` the release runs in the supply-chain ledger
    (`how=promote` when `component` is promote, else `deploy`): an
    explicit deploy, stage, promote or rollback is never held by the
    cooldown.

    ``pre_deploy_snapshot`` is the data as the release in ``history[0]``
    left it, which is what rollback restores with that release. Deploying
    the release that is already current again (a retry after a failed
    deploy, or a redeploy) keeps both: the newer snapshot holds data this
    release may already have changed.

    ``replaced_ref`` is the release the install transaction replaced, when
    it is not the recorded current one (a fix-forward over a rollback, or
    over an attempt that switched): that is the rollback target, paired
    with ``snapshot``, so history[0] names it.

    ``meta`` (deploy_meta) records who asked and how the switch went; the
    history entry the next switch pushes carries it with the release.

    ``digests`` (the state's) records the digests this release runs
    (supply_chain.release_record). The history entry the next switch
    pushes holds what that release was running when it was replaced: those
    digests as the ledger approves them then (release_record.as_running:
    the nightly gate may have moved them since its switch). So a rollback
    restores the digests its target ran, not what a shared tag names by
    then. An entry whose replaced release is not the recorded current one,
    or was switched before digests were recorded, has none (null). The
    push never raises (_was_running): the new release has started.

    Then the image pins of the release before are cleared
    (clear_release_overrides), in the same step as the approval: from here
    on a start runs the approved digests, not a pin.

    The state is written before the ledger. If the ledger write then fails
    (it raises: StateError, OSError), the state names this release while
    the ledger still approves the one before, so the next restart is
    refused by the digest check, naming the redeploy, which records both
    again. Nothing runs digests the box did not approve.

    Last, a staged identity membership change is committed when ``meta``
    records the switch as deployed, else reverted (identity_deploy.settle;
    no helper call on a box without identity).
    """
    state_path = paths.project_deploy_state(project_name)
    current = read_state(state_path)

    history = current.get("history", [])
    if current.get("current_ref") == ref:
        snapshot = current.get("pre_deploy_snapshot", "")
        # The same release again with no one named (a resume): it stays attributed to whoever
        # began it. A named caller (an owner redeploy, a timer rebuild) replaces it.
        began = current.get("meta")
        if meta is not None and meta.get("by") is None and began:
            meta = {**meta, "by": began.get("by"), "via": began["via"]}
    elif "current_ref" in current:
        replaced = replaced_ref or current["current_ref"]
        was_current = replaced == current["current_ref"]
        history.insert(0, {
            "ref": replaced,
            "deployed_at": current.get("deployed_at", "") if was_current else "",
            "snapshot": current.get("pre_deploy_snapshot", ""),
            "meta": current.get("meta") if was_current else None,
            "digests": _was_running(paths, project_name, state_path,
                                    current.get("digests")) if was_current else None,
        })
        history = history[:10]

    now_iso = datetime.now(timezone.utc).isoformat()
    # Merge, never rebuild: other writers keep keys here too, notably
    # project_id, which the name/ULID collision guard reads (audit C-08).
    new_state = {
        **current,
        "current_ref": ref,
        "deployed_at": now_iso,
        # Drives the health-check grace window in health_state.update_health_state.
        # Updated on resume too; spurious mid-startup smoke flakes get masked.
        "last_started_at": now_iso,
        "pre_deploy_snapshot": snapshot or "",
        "history": history,
        "digests": digests_doc(digests),
        "meta": meta,
    }
    # Set once, on the first deploy only, and never moved. A project deployed before
    # this was kept stays without it: its age is unknown, so it is never "young".
    first = first_deployed_value(current, now_iso)
    if first is not None:
        new_state["first_deployed_at"] = first
    # This deploy paired (or chose not to pair) its rollback target with a
    # snapshot; one data chown took for it is spent either way.
    new_state.pop(PENDING_SNAPSHOT, None)
    # Which recorded bases reach each built service's running image; the CVE
    # scan scans the others and alerts (security_scan_build_only). None (not
    # worked out for this release): no record, so no base counts build-only.
    if digests.runtime is None:
        new_state.pop(RUNTIME_BASES, None)
    else:
        new_state[RUNTIME_BASES] = {s: sorted(refs) for s, refs in sorted(digests.runtime.items())}

    write_state(state_path, new_state)
    clear_release_overrides(paths, project_name)
    record_release(paths, project_name, digests, "promote" if component == "promote"
                   else "deploy", datetime.now(timezone.utc))
    # Membership changes commit only once the switch is recorded deployed (§4.1).
    identity_deploy.settle(paths, project_name, meta)


def _was_running(paths: BoxPaths, project_name: str, state_path: Path,
                 doc: object) -> dict | None:
    """The replaced release's recorded digests as the ledger approves them
    now (release_record.was_running). The new release has started, so
    this never raises: a digest the ledger does not approve keeps its
    switch-time value, and a switch-time record that cannot be read is
    null (rollback then reads its images from the local image store, and
    says so); each is a WARNING. None for a release switched before
    digests were recorded."""
    if doc is None:
        return None
    try:
        recorded = parse_digests(doc)
    except ValueError as e:
        _history_warning(paths, project_name,
                         f"{state_path}: the digests recorded for the replaced release cannot "
                         f"be read ({e}), so its history entry records none; a rollback to "
                         f"it reads its images from the local image store")
        return None
    try:
        ledger = read_ledger(paths, project_name)
    except StateError as e:
        _history_warning(paths, project_name, f"{e}")
        ledger = None
    running, kept = was_running(recorded, ledger)
    for what in kept:
        _history_warning(paths, project_name,
                         f"the supply-chain ledger approves no digest for {what} of the "
                         f"replaced release, so its history entry keeps the digest it was "
                         f"switched to; a rollback to it runs that digest")
    return digests_doc(running)


def _history_warning(paths: BoxPaths, project_name: str, text: str) -> None:
    print(f"  WARNING: {text}")
    log_warning("deploy", text, paths, project=project_name)


def clear_release_overrides(paths: BoxPaths, project_name: str) -> None:
    """Production runs the release just recorded (a redeploy of the same
    one included), from its own images: what ran on top of the release
    before goes, its image pins and the patch records and marker autofix
    kept for them, the failures it remembers for them, and an urgent patch
    queued for the release replaced (the next scan queues one for this
    release if it needs it). The switch
    rendered its overlay without the pins already, so only the records go
    (image_pins.forget_pins): nothing is rendered and Docker is not asked."""
    forget_pins(paths, project_name)
    clear_records(paths, project_name)
    clear_autofixing(paths, project_name)
    remove_queue_entry(paths, project_name)
    clear_failed(paths, project_name)


def snapshot_wanted(manifest: dict) -> bool:
    """Whether a release with this manifest takes a pre-deploy snapshot."""
    return bool(manifest.get("deploy", {}).get("snapshot_before_deploy", True)
                and manifest.get("backup", {}).get("type", "none") != "none")


def take_pre_deploy_snapshot(
    project_name: str, paths: BoxPaths, manifest: dict, no_snapshot: bool,
) -> str | None:
    """Back up project data before a new release starts. Returns its name.

    `manifest` is the manifest of the release whose data is being saved.
    A snapshot data chown or pause took of this release, before it stopped
    the backup service for this deploy, stands in for a new one while
    Docker shows that service has not run since: the dump has nothing to
    run in (pending_snapshot). A paused project's deploy (deploy_handover)
    has no other: its containers are stopped.
    """
    if no_snapshot or not snapshot_wanted(manifest):
        return None
    taken = pending_for_live(paths, project_name)
    if taken is not None:
        print(f"  Using the snapshot {taken['taken_by']} took before it stopped "
              f"{taken['service']} ({age(taken)} ago; it has not run since) as the "
              f"pre-deploy snapshot: {taken['name']}")
        return taken["name"]
    if is_paused(project_name, paths):
        print(f"  No pre-deploy snapshot: {project_name} is paused, so its containers are "
              f"stopped and no dump can run, and its pause recorded none this deploy can "
              f"use. A rollback of this deploy will not be able to restore data.")
        return None
    print("  Taking pre-deploy snapshot...")
    from boxmunge.backup import BackupKind
    from boxmunge.commands.backup_cmd import snapshot_locked
    result = snapshot_locked(project_name, paths, kind=BackupKind.PREDEPLOY, manifest=manifest)
    if result.rc != 0 and result.signer is not None:
        _signer_failed(paths, project_name, result.signer)
        return None
    if result.rc != 0:
        print("  WARN: Pre-deploy backup failed — continuing deploy. "
              "A rollback of this deploy will not be able to restore data.")
        return None
    name = result.snapshot.name if result.snapshot is not None else None
    if name is None:
        print("  WARN: The backup wrote no pre-deploy snapshot (it said why above). "
              "A rollback of this deploy will not be able to restore data.")
    return name


def _signer_failed(paths: BoxPaths, project_name: str, signer: SignerError) -> None:
    """A pre-deploy snapshot the backup signer could not sign: the deploy
    goes on, as for any failed pre-deploy backup, but loudly. The failure
    is recorded as a backup failure (backup-freshness reports it until a
    good backup) and alerted now."""
    from boxmunge.backup_alerts import deliver
    from boxmunge.backup_evidence import record_failure
    from boxmunge.notify import notify
    cause = (f"the pre-deploy snapshot was not taken: the backup signer is not available "
             f"({signer.cause}). Fix: {signer.fix}")
    print(f"  WARN: Pre-deploy backup NOT taken: the backup signer is not available "
          f"({signer.cause}). Fix: {signer.fix}. The deploy continues without a data "
          f"snapshot: a rollback of this deploy will not be able to restore data.",
          file=sys.stderr)
    log_warning("deploy", f"Deploy continues without a data snapshot: {cause}", paths,
                project=project_name)
    record_failure(paths, project_name, cause)
    deliver(paths, notify)


def snapshot_live_release(
    project_name: str, paths: BoxPaths, no_snapshot: bool,
) -> str | None:
    """Pre-deploy snapshot of the release that is about to be replaced.

    Uses the live manifest: the outgoing release backs up its own data.
    """
    try:
        live_manifest = load_manifest(paths.project_manifest(project_name))
    except ManifestError as e:
        print(f"  WARN: Cannot read the live manifest ({e}); no pre-deploy "
              f"snapshot. A rollback of this deploy will not be able to "
              f"restore data.")
        return None
    return take_pre_deploy_snapshot(project_name, paths, live_manifest, no_snapshot)


def post_deploy_diagnostics(
    project_name: str, paths: BoxPaths, project_dir: Path, manifest: dict,
) -> None:
    """v0.9: 8-second post-up scan for read-only-fs errors.

    Best-effort by design: the goal is operator visibility, not gating. Hints
    point operators at services.<svc>.writable.ephemeral when a missing
    declaration crashes the container. Failures are logged, never raised.
    """
    try:
        from boxmunge.writable_diagnostics import run_post_deploy_diagnostics
        hints = run_post_deploy_diagnostics(project_dir, manifest)
        for svc_name, hint in hints.items():
            print(hint)
            log_warning(
                "deploy",
                f"writable-fs error detected in {svc_name}",
                paths, project=project_name,
                detail={"event": "writable_diagnostic", "service": svc_name},
            )
    except Exception as e:
        log_warning(
            "deploy", f"writable diagnostics raised: {e}",
            paths, project=project_name,
        )


def smoke_ok(
    project_name: str, paths: BoxPaths, project_dir: Path, manifest: dict,
    compose_files: list[str],
) -> bool:
    """The gate probe for gated routes, then per-service smoke tests inside the
    containers, once the app has had time to come up (smoke_ready). False on
    failure; a failed gate probe is never downgraded. The gate probe asks the
    box's Caddy and identity service, not the app, so it needs no wait."""
    if not identity_deploy.gate_probe_ok(paths, project_name, manifest):
        return False
    has_smoke = any(svc.get("smoke") for svc in manifest.get("services", {}).values())
    if not has_smoke:
        return True
    print("  Running smoke tests in containers...")
    from boxmunge.commands.check import should_downgrade_smoke_failure, smoke_after_start
    from boxmunge.run_as import default_user_hint
    smoke_result = smoke_after_start(
        project_dir, manifest, compose_files, project_name,
        hint=lambda svc: default_user_hint(paths, project_name, svc))
    if smoke_result.status == "ok":
        print("  Smoke tests passed.")
        return True
    if should_downgrade_smoke_failure(project_name, paths):
        print(f"  WARN: Smoke test {smoke_result.status} (first deploy — "
              f"downgraded to warning): {smoke_result.message}")
        log_warning("deploy", f"First deploy smoke {smoke_result.status} "
                    f"downgraded: {smoke_result.message}",
                    paths, project=project_name)
        return True
    print(f"  ERROR: Smoke test {smoke_result.status}: {smoke_result.message}",
          file=sys.stderr)
    log_error("deploy", f"Smoke test {smoke_result.status}: {smoke_result.message}",
              paths, project=project_name)
    return False


def going_ahead(paths: BoxPaths, dry_run: bool) -> None:
    """A deploy going ahead ends the upgrade's probation; a dry run does not.

    Called once there is a release to deploy, before the last checks of the
    bundle, commit and images: a deploy one of those refuses has already
    ended it. One refused before this call has not."""
    if not dry_run:
        clear_probation_if_active(paths, "deploy")
