"""boxmunge rollback <project> — undo the last deploy: its code and its data.

A bundle project puts back the release the last deploy replaced (kept in
``.releases/previous/``) together with the data snapshot taken just before
that deploy. A git project checks out the commit the last deploy (or an
open install) replaced and restores that snapshot (commands/rollback_git).
The snapshot is checked as its restore will check it, its contents hashed
(snapshot_trust.preview_whole), before anything is installed: a snapshot
restore would refuse never leaves a rollback half done. Both run in a `rollback` install transaction, on the image digests the
target ran (recorded in the deploy history at its switch), never what a
tag names now; a target recorded before digests were resolves them from
the local image store, and says so. Whenever either half is
missing, rollback refuses and says why; it never reports success for a
half-done rollback (audit C-02).
"""

import os
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path

from boxmunge import release_pin
from boxmunge.consent_snapshot_client import update as update_consent_snapshot
from boxmunge.deploy_meta import build as release_meta, owner
from boxmunge.commands import identity_deploy
from boxmunge.commands.deploy_steps import record_deploy_state
from boxmunge.commands.deploy_window import (
    WINDOW_ERRORS, candidate_tree_writes, installed_writes, refuse_before_install, refusal,
    window_failed,
)
from boxmunge.commands.deploy_window_git import installed_leftovers, leftover_refusal
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.commands.confirm import confirm
from boxmunge.commands.deploy import (
    NotStarted, replace_release, run_pre_deploy_hook,
)
from boxmunge.commands.release_config import (
    decide_release_users, generate_release_config, promote_candidates,
)
from boxmunge.commands.restore import restore_locked
from boxmunge.commands.security_regression_guard import (
    OVERRIDE_FLAG, REASON_OPTION, SecurityRegressionRefused,
)
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import ComposeRefused, check_start
from boxmunge.crashpoint import crash_point
from boxmunge.docker_run import DockerError
from boxmunge.data_dirs import log_kept, set_aside_announcer
from boxmunge.fileutil import project_lock, LockError
from boxmunge.intake import (
    IntakeError, check_installable, report_refusal, validate_release_tree,
)
from boxmunge.lifecycle import refuse_if_blocked
from boxmunge.log import log_error, log_operation
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.pause import is_paused
from boxmunge.paths import BoxPaths
from boxmunge.probation import clear_probation_if_active
from boxmunge.release import (
    ReleaseStateError, discard_previous_release, install_release, live_ref,
    load_previous_release, mark_live, sync_release_code,
)
from boxmunge.release_keep import ensure_kept_pairing
from boxmunge.redeploy_hint import deploy_known_good
from boxmunge.release_target import DeployRefused
from boxmunge.run_as import RunAsError
from boxmunge.snapshot_trust import SnapshotRefused, TrustOptions, preview, preview_whole
from boxmunge.release_txn import (
    InstallTxn, advance, close_txn, load_txn, open_txn, rewind_install, stale_reason,
    start_refusal, supersede_txn,
)
from boxmunge.staged_release import sweep_debris
from boxmunge.staging_isolation import StagingIsolationError, check_install_isolation
from boxmunge.state import StateError, read_state
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.release_digests import ReleaseDigests
from boxmunge.supply_chain.release_record import as_running, history_digests


class RollbackUnavailable(Exception):
    """Rollback cannot restore both the code and the data; says why."""


@dataclass(frozen=True)
class RollbackTarget:
    ref: str
    snapshot: str            # data snapshot to restore; "" when there is no data
    tree: Path | None        # previous release tree (bundle projects)
    # The digests it ran, from the deploy history; None when none were
    # recorded (deployed before boxmunge recorded them).
    digests: ReleaseDigests | None = None
    # When/what replaced it, for the plan. Not compared: repairing an open
    # install's pairing rewrites it under the lock (ensure_kept_pairing).
    note: str = field(default="", compare=False)
    # What the snapshot's signature says (snapshot_trust), for the plan.
    signature: tuple[str, ...] = field(default=(), compare=False)


def _backup_type(manifest_path: Path) -> str:
    try:
        manifest = load_manifest(manifest_path)
    except ManifestError as e:
        raise RollbackUnavailable(f"cannot read {manifest_path}: {e}") from e
    return manifest.get("backup", {}).get("type", "none")


def required_snapshot(snapshot: str, backup_type: str, paths: BoxPaths,
                       project_name: str) -> str:
    """The data snapshot to restore ("" for a project with no data)."""
    if backup_type == "none":
        return ""
    if not snapshot:
        raise RollbackUnavailable(
            "no pre-deploy data snapshot was taken when that release was "
            "replaced (the backup failed, or --no-snapshot was used). Rolling "
            "back the code alone would run the old release against data the "
            "newer one may have changed. Restore data with 'restore' and "
            "deploy a known-good bundle instead."
        )
    if not (paths.project_backups(project_name) / snapshot).exists():
        raise RollbackUnavailable(
            f"the pre-deploy data snapshot {snapshot} is no longer in backups/"
        )
    return snapshot


def checked_target(paths: BoxPaths, project_name: str, target: RollbackTarget,
                   txn: InstallTxn | None, *, whole: bool) -> RollbackTarget:
    """`target`, with what its snapshot's signature says, once the snapshot
    is one restore would accept (no override: a rollback passes none). With
    `whole` (under the lock, before anything is installed) its contents are
    hashed too (snapshot_trust.preview_whole, seconds per GiB), so a refused
    snapshot never leaves a rollback half done; the plan checks only the
    signature (preview). A rollback that already restored its snapshot does
    not read it again. Raises RollbackUnavailable."""
    if not target.snapshot or (txn is not None and txn.source == "rollback"
                               and txn.reached("data_restored")):
        return target
    try:
        check = preview_whole if whole else preview
        claim = check(paths, project_name, target.snapshot, TrustOptions())
    except SnapshotRefused as e:
        raise RollbackUnavailable(
            f"its data snapshot would be refused: {e.cause}. Nothing was changed. A "
            f"rollback takes no override; {e.fix[0].lower()}{e.fix[1:]}") from None
    return replace(target, signature=tuple(claim.describe()))


def recorded_digests(paths: BoxPaths, project_name: str, ref: str) -> ReleaseDigests | None:
    """The digests the deploy state records for release `ref`
    (release_record.history_digests); for the live release an open install
    replaces, as the ledger approves them now (as_running). Raises
    RollbackUnavailable, naming what to do, for a record that cannot be
    read or a live release the ledger does not approve: before anything
    runs."""
    path = paths.project_deploy_state(project_name)
    try:
        state = read_state(path)
        recorded = history_digests(state, ref)
    except (StateError, ValueError) as e:
        raise RollbackUnavailable(
            f"the image digests {path} records for {ref} cannot be read ({e}). Nothing was "
            f"changed. Deploy a known-good release instead: "
            f"{deploy_known_good(paths, project_name)}") from e
    if recorded is None or state.get("current_ref") != ref:
        return recorded
    try:
        return as_running(recorded, read_ledger(paths, project_name))
    except (StateError, ValueError) as e:
        raise RollbackUnavailable(
            f"which image digests {ref} runs now cannot be told ({e}). Nothing was changed. "
            f"Abandon the open install if it allows it (`prod-deploy {project_name} "
            f"--abandon`), or deploy a known-good release, which records its digests "
            f"afresh: {deploy_known_good(paths, project_name)}") from e


def find_rollback_target(paths: BoxPaths, project_name: str,
                         txn: InstallTxn | None = None) -> RollbackTarget:
    """What rollback would restore. Raises RollbackUnavailable with the reason.

    With an open install ``txn`` that kept (or took over) the previous
    release, its snapshot is the one that pairs with it: previous.json may
    not say so yet after a crash (ensure_kept_pairing)."""
    project_dir = paths.project_dir(project_name)
    if not (project_dir / "manifest.yml").exists():
        raise RollbackUnavailable("the project has not been deployed")

    if (project_dir / "repo").exists():
        from boxmunge.commands.rollback_git import git_rollback_target
        return git_rollback_target(paths, project_name, txn)

    try:
        previous = load_previous_release(paths, project_name)
    except ReleaseStateError as e:
        raise RollbackUnavailable(str(e)) from e
    if previous is None:
        raise RollbackUnavailable(
            "no previous release is kept. Rollback restores the release the "
            "last bundle deploy replaced; there is none after a first deploy, "
            "or once a rollback has used it. Deploy a known-good bundle instead."
        )
    paired = previous.data_snapshot
    if (txn is not None and txn.source != "rollback" and txn.replaced_ref is not None
            and not txn.abandoning and txn.reached("previous_kept")):
        paired = txn.snapshot
    snapshot = required_snapshot(
        paired, _backup_type(previous.tree / "manifest.yml"), paths, project_name)
    return RollbackTarget(
        ref=previous.ref, snapshot=snapshot, tree=previous.tree,
        digests=recorded_digests(paths, project_name, previous.ref),
        note=f"replaced {previous.replaced_at} by {previous.replaced_by}",
    )


def run_rollback(project_name: str, paths: BoxPaths, yes: bool = False,
                 leave_realm: bool = False) -> int:
    """rollback: show the plan, confirm, take the project lock and roll back.
    `leave_realm`: the target has no identity and the project leaves its realm
    (identity_deploy.rollback_refusal); a rollback never changes membership otherwise."""
    if refuse_if_blocked(project_name, paths, rollback=True):
        return 1
    # Checked before the prompt too (and again under the lock): an open
    # install may make a rollback meaningless, or already finished.
    ok, txn = _open_install(project_name, paths)
    if not ok:
        return 1
    if _rollback_finished(paths, project_name, txn):
        return _locked(project_name, paths, None)
    try:
        target = checked_target(paths, project_name,
                                find_rollback_target(paths, project_name, txn), txn,
                                whole=False)
    except RollbackUnavailable as e:
        print(f"ERROR: Cannot roll back {project_name}: {e}", file=sys.stderr)
        return 1

    if _reserved_refused(paths, project_name, target) or identity_deploy.rollback_refused(
            paths, project_name, target, leave_realm=leave_realm):
        return 1
    print(f"Rollback {project_name}:")
    print(f"  Code: {target.ref}" + (f" ({target.note})" if target.note else ""))
    if target.snapshot:
        print(f"  Data: restore snapshot {target.snapshot}")
        for text in target.signature:
            print(f"        {text}")
    else:
        print("  Data: nothing to restore (backup.type: none)")
    if target.digests is not None:
        print("  Images: the digests it ran, as recorded at its deploy")
    else:
        print("  Images: no image digests were recorded for it (deployed before boxmunge "
              "recorded them); they are read from this box's local image store")

    if not yes:
        if not confirm("rollback"):
            return 1

    return _locked(project_name, paths, target, leave_realm)


def _locked(project_name: str, paths: BoxPaths, expected: RollbackTarget | None,
            leave_realm: bool = False) -> int:
    try:
        with project_lock(project_name, paths):
            return rollback_locked(project_name, paths, expected=expected,
                                   leave_realm=leave_realm)
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def rollback_locked(project_name: str, paths: BoxPaths,
                    expected: RollbackTarget | None = None, leave_realm: bool = False) -> int:
    """The rollback core. Caller holds the project lock; never takes it.

    Eligibility and the target are worked out here, under the lock.
    ``expected`` is the plan the operator confirmed: if the deploy state
    changed since, nothing is done.
    """
    if not release_pin.holds(paths, project_name, "rollback"):
        return 1
    if refuse_if_blocked(project_name, paths, rollback=True):
        return 1
    ok, txn = _open_install(project_name, paths)
    if not ok:
        return 1
    if _rollback_finished(paths, project_name, txn):
        return _finish_rollback(project_name, paths, txn)
    try:
        if txn is not None:
            ensure_kept_pairing(paths, project_name, txn)
        target = checked_target(paths, project_name,
                                find_rollback_target(paths, project_name, txn), txn,
                                whole=True)
    except (OSError, RollbackUnavailable) as e:
        print(f"ERROR: Cannot roll back {project_name}: {e}", file=sys.stderr)
        return 1
    if expected is not None and target != expected:
        print("ERROR: Deploy state changed before the lock was acquired.",
              file=sys.stderr)
        return 1
    if _reserved_refused(paths, project_name, target) or identity_deploy.rollback_refused(
            paths, project_name, target, leave_realm=leave_realm):
        return 1
    clear_probation_if_active(paths, "rollback")
    return _run_rollback_inner(project_name, paths, target, txn)


def _reserved_refused(paths: BoxPaths, project_name: str, target: RollbackTarget) -> bool:
    from boxmunge.commands.rollback_git import reserved_refusal
    reason = reserved_refusal(paths, project_name, target)
    if reason is not None:
        print(f"ERROR: rollback {project_name} refused: {reason}.\n  Nothing was changed.",
              file=sys.stderr)
    return reason is not None


def _open_install(project_name: str, paths: BoxPaths) -> tuple[bool, InstallTxn | None]:
    """(eligible, the open install). Prints why when not eligible."""
    try:
        txn = load_txn(paths, project_name)
    except ReleaseStateError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return False, None
    if txn is None:
        return True, None
    stale = stale_reason(paths, project_name, txn)
    if stale:
        print(f"ERROR: {start_refusal(paths, project_name, txn, stale)}.", file=sys.stderr)
        return False, None
    if txn.abandoning:
        print(f"ERROR: Cannot roll back {project_name}: {start_refusal(paths, project_name, txn, None)}.",
              file=sys.stderr)
        return False, None
    if not txn.data_may_have_changed():
        what = (f"`prod-deploy {project_name} --abandon` puts `{txn.replaced_ref}`'s files back"
                if txn.replaced_ref else
                f"`prod-deploy {project_name} --abandon` removes this first deploy's code")
        print(f"ERROR: Cannot roll back {project_name}: nothing to roll back: production's "
              f"containers and data are untouched; {what}.", file=sys.stderr)
        return False, None
    return True, txn


def _rollback_finished(paths: BoxPaths, project_name: str, txn: InstallTxn | None) -> bool:
    """A rollback that reached switching drops its target's metadata only
    once production runs the target: a crash after that left it open."""
    # A git rollback keeps no previous.json: its rerun replays the switch.
    return (txn is not None and txn.source == "rollback" and txn.reached("switching")
            and not (paths.project_dir(project_name) / "repo").is_dir()
            and not os.path.lexists(paths.project_releases(project_name) / "previous.json"))


def _finish_rollback(project_name: str, paths: BoxPaths, txn: InstallTxn) -> int:
    print(f"The rollback of {project_name} to {txn.ref} had already succeeded; "
          f"finishing it.")
    try:
        discard_previous_release(paths, project_name)
    except (OSError, ReleaseStateError) as e:
        print(f"ERROR: Removing the used rollback target failed: {e}", file=sys.stderr)
        return 1
    update_consent_snapshot(paths, "publish", project_name)
    close_txn(paths, project_name, txn)
    log_operation("rollback", f"Finished the rollback to {txn.ref} after an interruption",
                  paths, project=project_name)
    print(f"\n{project_name}: rollback complete")
    return 0


def _restore_data(project_name: str, paths: BoxPaths, snapshot: str, txn: str | None) -> bool:
    print("\n--- Restoring data ---")
    if restore_locked(project_name, paths, snapshot=snapshot, txn=txn) != 0:
        print(f"ERROR: Restoring {snapshot} failed — rollback incomplete. Rerun "
              f"'rollback {project_name}' once the cause is fixed.", file=sys.stderr)
        log_error("rollback", f"Data restore failed: {snapshot}", paths,
                  project=project_name)
        return False
    return True


def _run_rollback_inner(
    project_name: str, paths: BoxPaths, target: RollbackTarget, txn: InstallTxn | None,
) -> int:
    if target.tree is None:
        from boxmunge.commands.rollback_git import roll_back_git
        rc = roll_back_git(project_name, paths, target, txn)
    else:
        rc = _roll_back_release(project_name, paths, target, target.tree, txn)
    if rc != 0:
        print("ERROR: Rollback incomplete — see the errors above.", file=sys.stderr)
        return rc

    log_operation(
        "rollback",
        f"Rollback completed: code {target.ref}, "
        f"data {target.snapshot or 'none (no backups)'}",
        paths, project=project_name,
    )
    print(f"\n{project_name}: rollback complete")

    from boxmunge.webhooks import webhook_safe
    webhook_safe("rollback", project_name, paths)
    return 0


def _roll_back_release(project_name: str, paths: BoxPaths, target: RollbackTarget,
                       tree: Path, current: InstallTxn | None) -> int:
    """Bundle project, in a `rollback` transaction: code, data, hook, start.
    The target stays in previous/ until the rollback has succeeded, so a
    rerun after any failure or crash resumes from the recorded phase."""
    print("\n--- Checking the previous release ---")
    try:
        manifest = validate_release_tree(tree, project_name, paths, "rollback",
                                         lenient_values=True, runs_pre_deploy=True)
        check_installable(tree, paths.project_dir(project_name))
    except IntakeError as e:
        return report_refusal(e)
    try:  # D8, before the transaction opens
        sweep_debris(paths, project_name)
        check_install_isolation(paths, project_name, tree, manifest)
    except (StagingIsolationError, OSError) as e:
        print(f"ERROR: {e}\n  Nothing was changed.", file=sys.stderr)
        return 1
    try:
        found = candidate_tree_writes(paths, project_name, tree, manifest)
    except WINDOW_ERRORS as e:
        return window_failed(f"rollback {project_name}", e)
    if found:
        return refuse_before_install(project_name, paths, "rollback", current, refusal(
            f"The rollback to {target.ref}", f"rollback {project_name}", found,
            two_steps=False))
    txn = current
    if txn is None or txn.source != "rollback":
        try:
            replaced = live_ref(paths, project_name)
        except ReleaseStateError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        fields = {"source": "rollback", "ref": target.ref, "staged_id": None,
                  "replaced_ref": replaced, "snapshot": target.snapshot}
        txn = (supersede_txn(paths, project_name, txn, phase="committed", **fields)
               if txn is not None else open_txn(paths, project_name, **fields))
    crash_point("rollback.committed")
    if not txn.reached("installed"):
        print("--- Restoring code ---")
        try:
            kept = install_release(tree, paths.project_dir(project_name),
                                   set_aside_announcer(paths, project_name, "rollback"))
            mark_live(paths, project_name, target.ref)
            log_kept(paths, project_name, kept, "rollback")
            sync_release_code(paths.project_dir(project_name))
        except (OSError, ValueError) as e:
            print(f"ERROR: Restoring the previous release failed part-way: {e}. Rerun "
                  f"'rollback {project_name}' to finish it.", file=sys.stderr)
            log_error("rollback", f"Code restore failed: {e}", paths, project=project_name)
            return 1
        txn = advance(paths, project_name, txn, "installed")
    crash_point("rollback.installed")
    restored: ReleaseDigests | None = None
    if not txn.reached("data_restored"):
        if target.snapshot:
            restored = restore_rolled_back_data(project_name, paths, manifest,
                                                target.snapshot, txn, target.digests)
            if restored is None:
                return 1
        txn = advance(paths, project_name, txn, "data_restored")
    crash_point("rollback.data_restored")
    return start_rolled_back(project_name, paths, manifest, target, txn, restored=restored)


def restore_rolled_back_data(project_name: str, paths: BoxPaths, manifest: dict,
                              snapshot: str, txn: InstallTxn,
                              recorded: ReleaseDigests | None) -> ReleaseDigests | None:
    """Restore the snapshot into the restored release, on the digests it
    `recorded` (None: resolved from the local image store); the digests
    its restore started it on, or None (reported) when it failed."""
    # restore runs the restored release's compose; give it a matching
    # overlay, and record its files and mounts as a deploy does (it was
    # validated above), before restore checks and starts the backup
    # service. Otherwise that check compares the old release with the
    # record of the release it just replaced, and refuses.
    try:
        # The backup service restores as the user the restored release runs as.
        decision = decide_release_users(project_name, paths, manifest, "rollback",
                                        pull=False, carry_record=True, recorded=recorded)
        # The backup service is the restored release's: its images get
        # their names now, not at the switch.
        promote_candidates(paths, project_name)
        prepare_compose_override(paths, manifest, component="rollback",
                                 users=decision.users or None, installing=True,
                                 **decision.digests.overlay())
        check_start(paths, project_name, component="rollback",
                    compose_files=["compose.yml", "compose.boxmunge.yml"],
                    record=True, deploying=True, txn=txn.id)
    except SecurityRegressionRefused as e:
        _guard_refused(project_name, paths, e)
        return None
    except (ComposeRefused, DeployRefused, DockerError, OSError, RunAsError, ValueError) as e:
        print(f"ERROR: {e}. Rerun 'rollback {project_name}' once the cause is fixed.",
              file=sys.stderr)
        return None
    return decision.digests if _restore_data(project_name, paths, snapshot, txn.id) else None


def _installed_refused(project_name: str, paths: BoxPaths, manifest: dict,
                       txn: InstallTxn, retired: tuple[str, ...]) -> bool:
    """Whether a live container can change the restored release's files
    before its hook (one may have started again since the check before the
    install), or a git checkout kept files a container could have written
    (deploy_window_git); reported, and the rollback sent back to install
    its files again."""
    command = f"rollback {project_name}"
    what = f"The rollback to {txn.ref}"
    try:
        found = installed_writes(paths, project_name, manifest)
        leftovers = [] if found else installed_leftovers(paths, project_name, retired)
    except WINDOW_ERRORS as e:
        message = (f"Checking the running containers' read-write mounts failed: {e}. "
                   f"Run '{command}' again once the cause is fixed.")
    else:
        if not found and not leftovers:
            return False
        message = (refusal(what, command, found, installed=True, two_steps=False,
                           hook_ran=txn.reached("hook_started")) if found else
                   leftover_refusal(what, command, paths.project_dir(project_name) / "repo",
                                    leftovers, retired))
    try:
        rewind_install(paths, project_name, txn)
    except (OSError, ReleaseStateError) as e:
        message += f" Recording that its files must be installed again failed: {e}."
    print(f"ERROR: {message}", file=sys.stderr)
    log_error("rollback", message, paths, project=project_name)
    return True


def start_rolled_back(project_name: str, paths: BoxPaths, manifest: dict,
                       target: RollbackTarget, txn: InstallTxn, *,
                       restored: ReleaseDigests | None, retired: tuple[str, ...] = ()) -> int:
    """Start the restored release. `restored`: the digests this run's data
    restore started it on (None: no restore ran in this run); the switch
    runs and approves those, so what production started is what is recorded."""
    print("\n--- Starting the previous release ---")
    if not txn.reached("switching"):
        if _installed_refused(project_name, paths, manifest, txn, retired):
            return 1
        if not txn.reached("hook_started"):
            txn = advance(paths, project_name, txn, "hook_started")
        crash_point("rollback.hook_started")
        rc = run_pre_deploy_hook(project_name, paths, manifest)
        if rc != 0:
            print(f"ERROR: The pre-deploy hook failed; rerun 'rollback {project_name}' "
                  f"once it is fixed.", file=sys.stderr)
            return rc
    try:
        decision = decide_release_users(project_name, paths, manifest, "rollback",
                                        pull=False, carry_record=True,
                                        recorded=target.digests)
        digests = restored if restored is not None else decision.digests
        generate_release_config(project_name, paths, manifest, "rollback", decision.users,
                                digests)
    except SecurityRegressionRefused as e:
        _guard_refused(project_name, paths, e)
        return 1
    except (DeployRefused, DockerError, OSError, ValueError) as e:
        print(f"ERROR: Generating the previous release's configs failed: {e}. Rerun "
              f"'rollback {project_name}' once the cause is fixed.", file=sys.stderr)
        log_error("rollback", f"Config generation failed: {e}", paths, project=project_name)
        return 1
    if not txn.reached("switching"):
        txn = advance(paths, project_name, txn, "switching")
    crash_point("rollback.switching")
    try:
        rc = replace_release(project_name, paths, manifest, target.ref, None,
                             component="rollback", txn=txn.id, digests=digests)
    except NotStarted:
        _report_not_started(project_name, paths, target, txn, digests)
        return 1
    if rc == 0 and target.tree is not None:
        discard_previous_release(paths, project_name)
    close_txn(paths, project_name, txn)
    return rc


def _guard_refused(project_name: str, paths: BoxPaths, e: SecurityRegressionRefused) -> None:
    """The previous release carries a known-exploited CVE (or could not be
    shown not to): its problems, then the exits a rollback has."""
    print("ERROR: The deploy guard refused the previous release:", file=sys.stderr)
    for line in e.reasons:
        print(f"  {line}", file=sys.stderr)
    print(f"  Roll back anyway, having judged the risk: 'rollback {project_name} "
          f"{OVERRIDE_FLAG} {REASON_OPTION} \"<why>\"' (logged and alerted). Or deploy a "
          f"release with the fix: upload it and run 'prod-deploy {project_name}'.",
          file=sys.stderr)
    log_error("rollback", "The deploy guard refused the previous release: "
              + "; ".join(e.reasons), paths, project=project_name)


def _report_not_started(project_name: str, paths: BoxPaths, target: RollbackTarget,
                        txn: InstallTxn, digests: ReleaseDigests) -> None:
    """The switch's start was refused before `compose up`. The install stays
    open for a rerun. If this rollback restored data, the restore started
    the previous release, unless it left the project stopped (paused, or
    stopped by the health monitor): then production runs it, so the switch
    is recorded (a rerun records it again, keeping the pairing)."""
    restored = bool(target.snapshot) and txn.reached("data_restored")
    left_down = is_paused(project_name, paths) or is_monitor_stopped(project_name, paths)
    if restored and not left_down:
        record_deploy_state(paths, project_name, target.ref, None, digests=digests,
                            component="rollback", meta=release_meta("rollback", 1, None))
        update_consent_snapshot(paths, "publish", project_name)
        print(f"ERROR: {target.ref} runs on the restored data ({target.snapshot}): the "
              f"restore started it. Its start for the switch was refused, so it was not "
              f"checked or smoke-tested. Rerun 'rollback {project_name}' once the cause "
              f"above is fixed.", file=sys.stderr)
        return
    if restored:
        print(f"ERROR: The data was restored ({target.snapshot}), but {target.ref} was not "
              f"started: its start was refused, and the restore left the project stopped. "
              f"Rerun 'rollback {project_name}' once the cause above is fixed.",
              file=sys.stderr)
        return
    print(f"ERROR: The previous release was not started; production's containers were not "
          f"changed. Rerun 'rollback {project_name}' once the cause above is fixed.",
          file=sys.stderr)


def cmd_rollback(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name
    from boxmunge.commands.security_regression_guard import (
        override_reason, regression_override,
    )
    parsed = parse_args(
        "rollback", args, flags={"--yes", "--leave-realm", OVERRIDE_FLAG}, options={REASON_OPTION},
        min_positional=1, max_positional=1,
    )
    project = require_project_name("rollback", parsed.positional[0], paths=BoxPaths())
    yes = parsed.has("--yes")

    paths = BoxPaths()
    with (release_pin.from_environment("rollback", project), owner(),
          regression_override(paths, project, override_reason("rollback", parsed))):
        sys.exit(run_rollback(project, paths, yes=yes, leave_realm=parsed.has("--leave-realm")))
