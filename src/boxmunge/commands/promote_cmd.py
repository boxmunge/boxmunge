# SPDX-License-Identifier: Apache-2.0
"""boxmunge promote <project> — deploy the staged release to production.

Promote is an ordinary install (deploy_tree_locked, source "staged") whose
tree is the slot's release, never a newer inbox bundle; a git slot runs
the git deploy (git_deploy.deploy_git_locked) of exactly its SHA, never
the branch's tip. It runs and approves exactly the image digests staging
ran (the slot's `image-digests.json`), never resolving them again, so a
tag that moved since the stage changes nothing. Once
replace_release returns the slot is marked retired, so it is never
promoted twice; on success staging is torn down. A killed promote is
finished by running promote again.

promote_locked runs the spec's steps as named functions, in order:
_eligibility, _verify_slot, _deploy (whose switch ends in _retire),
_teardown (in _teardown_after on success).
"""
from __future__ import annotations

from boxmunge.consent_snapshot_client import update as update_consent_snapshot

import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from boxmunge import release_pin
from boxmunge.commands.deploy import deploy_eligible
from boxmunge.deploy_meta import owner
from boxmunge.commands.deploy_tree import TreeDeploy, deploy_tree_locked
from boxmunge.commands.git_deploy import GitDeploy, deploy_git_locked
from boxmunge.commands.unstage_cmd import teardown_staging_locked
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.data_dirs import ReleaseStateError
from boxmunge.dns_preflight import release_ready
from boxmunge.fileutil import LockError, project_lock
from boxmunge.git_slot import GitRefError, is_full_sha, rev_parse
from boxmunge.git_target import recorded_target, require_target_files
from boxmunge.intake import IntakeError, check_installable, report_refusal, validate_release_tree
from boxmunge.log import log_error, log_operation
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.probation import clear_probation_if_active
from boxmunge.release_txn import (
    InstallTxn, close_txn, load_txn, options_text, rollback_refused,
)
from boxmunge.release import live_ref
from boxmunge.staged_release import (
    SlotDigests, SlotError, StagedRelease, has_slot, load_slot, load_slot_digests,
    promoted_debris, release_dir, slot_dir, sweep_debris, update_meta,
)
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "promote"


class _RetireFailed(Exception):
    """Recording the slot as retired failed after replace_release returned;
    the install stays open at switching."""

    def __init__(self, rc: int, cause: Exception) -> None:
        super().__init__(str(cause))
        self.rc = rc
        self.cause = cause


@dataclass(frozen=True)
class _Promotion:
    meta: StagedRelease
    txn: InstallTxn | None
    resuming: bool  # the open install is this slot's promote


def run_promote(project: str, paths: BoxPaths, dry_run: bool = False,
                pull: bool = True) -> int:
    """promote: take the project lock and promote staging to production."""
    try:
        with project_lock(project, paths):
            return promote_locked(project, paths, dry_run, pull)
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def promote_locked(project: str, paths: BoxPaths, dry_run: bool = False,
                   pull: bool = True, *, expected=None) -> int:
    """The promote core. Caller holds the project lock; never takes it.
    `pull`: False (--no-pull) builds without --pull even if the stage
    pulled. The bases the stage pinned are its own either way (the slot's
    record); only a base it left unpinned is built in the stage's pull
    mode (_deploy)."""
    if not release_pin.holds(paths, project, "promote"):
        return 1
    found = _eligibility(project, paths, dry_run)
    if isinstance(found, int):
        return found
    if dry_run:
        if found.meta.state != "retired" and not _dns_dry_run(project, paths):
            return 1
        what = ("finish tearing down staging" if found.meta.state == "retired"
                else f"promote '{project}' ({found.meta.ref}) to production")
        print(f"[DRY RUN] Would {what}")
        return 0
    if found.meta.state == "retired":
        return _finish_retired(project, paths, found)
    verified = _verify_slot(project, paths, found)
    if isinstance(verified, int):
        return verified
    manifest, staged = verified
    if expected is not None:
        from boxmunge.supply_chain.release_record import parse_digests
        if (found.resuming or found.meta.id != expected["slot"] or found.meta.ref != expected["ref"]
                or staged.digests != parse_digests(expected["digests"])):
            print("ERROR: Approved staged release changed. Nothing was deployed; request a new approval.", file=sys.stderr)
            return 1
        staged = replace(staged, digests=parse_digests(expected["digests"]))
    if not found.resuming and not release_ready(paths, project, manifest,
                                                command="promote"):
        return 1
    try:
        rc = _deploy(project, paths, found.meta, manifest, staged, pull)
    except _RetireFailed as e:
        return _report_retire_failed(project, paths, found.meta.ref, e)
    if rc != 0:
        return _report_failed(project, paths, found.meta, rc)
    return _teardown_after(project, paths, found.meta.ref)


def _eligibility(project: str, paths: BoxPaths, dry_run: bool) -> _Promotion | int:
    """Step 1, under the lock: not blocked, registered, a readable slot
    that finished staging (or this slot's open promote, to resume). Crash
    debris goes first (a dry run leaves it): a promote killed while
    dropping its announced slot is finished here."""
    if not deploy_eligible(project, paths):
        return 1
    txn = None
    try:
        if not has_slot(paths, project) and promoted_debris(paths, project):
            return _finish_dropped(project, paths, dry_run)
        if not dry_run:
            sweep_debris(paths, project)
        txn = load_txn(paths, project)
        meta = load_slot(paths, project)
    except (SlotError, ReleaseStateError, OSError) as e:
        print(f"ERROR: Cannot promote '{project}': {e}. {_unreadable_advice(project, txn)}",
              file=sys.stderr)
        return 1
    if meta is None:
        print(f"ERROR: No staged release for '{project}'.", file=sys.stderr)
        return 1
    resuming = txn is not None and txn.source == "staged" and txn.staged_id == meta.id
    if meta.state == "starting" and not resuming:
        print(f"ERROR: Cannot promote '{project}': the stage did not finish; stage again "
              f"or unstage.", file=sys.stderr)
        return 1
    return _Promotion(meta, txn, resuming)


def _dns_dry_run(project: str, paths: BoxPaths) -> bool:
    """The DNS preflight a promote would run, over the staged release's hosts."""
    try:
        manifest = load_manifest(release_dir(slot_dir(paths, project)) / "manifest.yml")
    except ManifestError as e:
        print(f"ERROR: The staged release's manifest cannot be read: {e}", file=sys.stderr)
        return False
    return release_ready(paths, project, manifest, command="promote")


def _unreadable_advice(project: str, txn: InstallTxn | None) -> str:
    """A slot record that cannot be read under this project's open promote
    cannot be resumed, and unstage keeps the slot for it: name the
    install's own ways out instead of a stage that would be refused."""
    if txn is None or txn.source != "staged":
        return "Stage again, or unstage."
    return (f"The promote of {txn.ref} is open (phase {txn.phase}) and cannot resume "
            f"without it: {options_text(project, txn, rerun=False)}")


def _finish_dropped(project: str, paths: BoxPaths, dry_run: bool) -> int:
    """Staging was down and the promotion announced; only the slot's
    removal was left (staged_release.drop_slot)."""
    if dry_run:
        print("[DRY RUN] Would finish removing the promoted staged slot")
        return 0
    sweep_debris(paths, project)
    print(f"{project}: promoted to production; finished removing the staged slot an "
          f"interrupted promote left. Production runs {live_ref(paths, project)}.")
    return 0


def _finish_retired(project: str, paths: BoxPaths, found: _Promotion) -> int:
    """A promote killed after replace_release returned: production was
    switched to the staged release, so only the close and the teardown are
    left. The slot records how the switch ended, and live.json what runs
    now (a deploy may have replaced it since), so a rerun says both."""
    if found.resuming:
        update_consent_snapshot(paths, "publish", project)
        close_txn(paths, project, found.txn)
    ref = found.meta.ref
    try:
        live = live_ref(paths, project)
    except ReleaseStateError as e:
        print(f"ERROR: Cannot tell which release is live: {e}", file=sys.stderr)
        return 1
    since = "" if live == ref else f", and {live} has been deployed since"
    if found.meta.switch_rc == 0:
        print(f"{ref} is already live in production; finishing the teardown of staging."
              if live == ref else f"{ref} was promoted, but {live} is live now (deployed "
              f"since); finishing the teardown of staging.")
        return _teardown_after(project, paths, ref, live)
    print(f"{ref} was switched to production but its promotion failed{since}; finishing "
          f"the teardown of staging.")
    if not _teardown(project, paths):
        return 1
    if live != ref:
        print(f"ERROR: staging was torn down; the promotion of {ref} failed after "
              f"production was switched{since}.", file=sys.stderr)
        return 1
    print(f"ERROR: staging was torn down, but the promotion of {ref} failed after "
          f"production was switched (see 'rollback {project}' below).", file=sys.stderr)
    report_failed_after_switch(project, paths, ref)
    return 1


def _verify_slot(project: str, paths: BoxPaths, found: _Promotion,
                 ) -> tuple[dict[str, Any], SlotDigests] | int:
    """Step 2: the slot's release must pass this boxmunge's checks (upgrades
    do not migrate the slot), and the slot must record the digests staging
    ran. A resume skips check_installable: the
    release is already partly in the project dir. A git slot's SHA must be
    a commit production's repository still has: its checkout happens there.
    Returns the release's manifest and its staged digests."""
    release = release_dir(slot_dir(paths, project))
    try:
        staged = load_slot_digests(slot_dir(paths, project))
    except StateError as e:
        way_out = (f"stage the release again (`stage {project}`), then promote" if not
                   found.resuming else f"the promote of {found.txn.ref} is open (phase "
                   f"{found.txn.phase}) and cannot resume without it: "
                   f"{options_text(project, found.txn, rerun=False)}")
        print(f"ERROR: Cannot promote '{project}': {e}. Promote runs exactly the images "
              f"staging ran, so it needs that record: {way_out}.", file=sys.stderr)
        log_error(COMPONENT, f"Promote refused: {e}", paths, project=project)
        return 1
    try:
        manifest = validate_release_tree(release, project, paths, COMPONENT)
        if found.meta.kind == "git":
            _require_commit(paths, project, found.meta.ref)
        elif not found.resuming:
            check_installable(release, paths.project_dir(project))
    except IntakeError as e:
        print("  The staged release no longer passes this boxmunge's checks; stage it "
              "again.", file=sys.stderr)
        return report_refusal(e)
    return manifest, staged


def _require_commit(paths: BoxPaths, project: str, sha: str) -> None:
    if not is_full_sha(sha):
        raise IntakeError(f"the git stage records {sha!r}, not a full commit SHA")
    try:
        found = rev_parse(paths.project_dir(project) / "repo", sha)
    except GitRefError as e:
        raise IntakeError(str(e)) from e
    if found != sha:
        raise IntakeError(f"production's repository no longer has the staged commit {sha}")
    try:
        require_target_files(paths.project_dir(project) / "repo", sha,
                             recorded_target(paths, project), "the staged commit")
    except (GitRefError, StateError) as e:
        raise IntakeError(str(e)) from e


def _deploy(project: str, paths: BoxPaths, meta: StagedRelease,
            manifest: dict[str, Any], staged: SlotDigests, pull: bool) -> int:
    """Step 3: the same install core as a deploy of that kind, over the
    slot's release (a git slot: its SHA, proved apart from staging with
    the slot's own clone), running the `staged` digests. A base the stage
    left unpinned is built as the stage built it: with --pull only if the
    stage pulled (and `pull`: the promote's --no-pull is kept)."""
    pull = pull and staged.pull
    print(f"Promoting {project} ({meta.ref}) from staging to production...")
    release = release_dir(slot_dir(paths, project))

    def installed() -> None:
        clear_probation_if_active(paths, "deploy")

    def switched(rc: int) -> None:
        _retire(project, paths, rc)

    if meta.kind == "git":
        return deploy_git_locked(project, paths, GitDeploy(
            sha=meta.ref, source="staged", staged_id=meta.id, component=COMPONENT,
            pull=pull, candidate=release, on_installed=installed, on_switched=switched,
            recorded=staged.digests))
    return deploy_tree_locked(project, paths, TreeDeploy(
        tree=release, ref=meta.ref, source="staged", staged_id=meta.id, manifest=manifest,
        component=COMPONENT, pull=pull, on_installed=installed, on_switched=switched,
        recorded=staged.digests))


def _retire(project: str, paths: BoxPaths, rc: int) -> None:
    """Step 4, once replace_release returns (any result) and before the
    transaction closes: the slot is never promoted again, and it records
    how the switch ended for a rerun that only has the teardown left."""
    try:
        meta = load_slot(paths, project)
        if meta is None:
            raise SlotError(f"the staged slot of '{project}' is gone")
        update_meta(paths, project, meta, state="retired", switch_rc=rc)
    except (SlotError, OSError) as e:
        raise _RetireFailed(rc, e) from e


def _report_retire_failed(project: str, paths: BoxPaths, ref: str, e: _RetireFailed) -> int:
    ended = "succeeded" if e.rc == 0 else f"failed (exit code {e.rc})"
    print(f"ERROR: The switch of production to {ref} {ended}, but recording the staged "
          f"slot as retired failed: {e}. "
          f"{_options_now(project, paths, ref, isinstance(e.cause, OSError))}.",
          file=sys.stderr)
    log_error(COMPONENT, f"Promotion of {ref}: recording the staged slot as retired "
              f"failed: {e}", paths, project=project)
    return 1


def _options_now(project: str, paths: BoxPaths, ref: str, slot_readable: bool) -> str:
    """The open install's ways out, read now, for a report that cannot rely
    on the slot record."""
    try:
        txn = load_txn(paths, project)
    except ReleaseStateError as e:
        return f"The install record cannot be read either: {e}"
    if txn is None:
        report_failed_after_switch(project, paths, ref)
        return f"'unstage {project}' removes staging"
    if not slot_readable:
        return _unreadable_advice(project, txn)
    return (f"The install of {txn.ref} stays open at {txn.phase}: "
            f"{options_text(project, txn, rollback_refused=rollback_refused(paths, project))}")


def _report_failed(project: str, paths: BoxPaths, meta: StagedRelease, rc: int) -> int:
    try:
        now = load_slot(paths, project)
    except SlotError as e:
        print(f"ERROR: The promotion of {meta.ref} failed, and the staged slot's record "
              f"cannot be read now ({e}). {_options_now(project, paths, meta.ref, False)}.",
              file=sys.stderr)
        log_error(COMPONENT, f"Promotion of {meta.ref} failed, and the staged slot's "
                  f"record cannot be read: {e}", paths, project=project)
        return rc if rc == 3 else 1
    if now is not None and now.state == "retired":
        report_failed_after_switch(project, paths, meta.ref)
        print(f"  Staging is still up; run 'unstage {project}' to remove it.",
              file=sys.stderr)
    else:
        print("ERROR: Production deploy failed. Staging is still live.", file=sys.stderr)
    # A hardening rejection keeps its exit code (3) so operators can tell
    # security policy failures from other deploy errors.
    return rc if rc == 3 else 1


def _teardown(project: str, paths: BoxPaths,
              announce: Callable[[], None] | None = None) -> bool:
    """Step 5: the unstage core, under the same lock."""
    print("  Tearing down staging...")
    if teardown_staging_locked(project, paths, component=COMPONENT, promoted=announce):
        return True
    print(f"ERROR: {project} is live in production, but tearing down staging failed "
          f"(see above). Run 'unstage {project}' to finish.", file=sys.stderr)
    log_operation(COMPONENT, "Staging teardown after the switch incomplete", paths,
                  project=project)
    return False


def _teardown_after(project: str, paths: BoxPaths, ref: str, live: str | None = None) -> int:
    """The teardown after a successful switch to ``ref``; ``live`` is what
    runs now when a deploy has replaced it since."""
    if not _teardown(project, paths, announce=lambda: _announce(project, paths, ref)):
        return 1
    if live is None or live == ref:
        print(f"{project}: promoted to production successfully.")
    else:
        print(f"{project}: {ref} was promoted and staging is torn down; production "
              f"runs {live}.")
    return 0


def _announce(project: str, paths: BoxPaths, ref: str) -> None:
    """The "Promoted" log line and webhook, once per slot: recorded in the
    slot first, so a rerun after a kill never repeats them (a kill between
    the record and the log line, with no I/O to wait on, loses them)."""
    meta = load_slot(paths, project)
    if meta is None:
        raise SlotError(f"the staged slot of '{project}' is gone")
    if meta.announced:
        return
    update_meta(paths, project, meta, announced=True)
    log_operation(COMPONENT, f"Promoted {ref} from staging to production", paths,
                  project=project, detail={"ref": ref})
    from boxmunge.webhooks import webhook_safe
    webhook_safe("promote", project, paths)


def report_failed_after_switch(project: str, paths: BoxPaths, staged_ref: str) -> None:
    # rollback imports deploy, which this module also builds on: imported
    # here, where it is needed, rather than at module load.
    from boxmunge.commands.rollback import RollbackUnavailable, find_rollback_target
    print(f"ERROR: The promotion failed after production was switched: production now "
          f"runs {staged_ref}.", file=sys.stderr)
    target = None
    if is_quarantined(project, paths):
        print(f"  It is still CVE-quarantined, so 'rollback {project}' is refused: fix the "
              f"cause and promote or deploy again, or run `boxmunge security resume "
              f"{project}`.", file=sys.stderr)
    else:
        try:
            target = find_rollback_target(paths, project)
        except RollbackUnavailable as e:
            print(f"  'rollback {project}' is not available: {e}. Fix the cause and deploy "
                  f"again.", file=sys.stderr)
    if target is not None:
        data = (f"restores the data snapshot {target.snapshot} taken before the promotion"
                if target.snapshot else "has no data to restore (backup.type: none)")
        print(f"  'rollback {project}' returns to {target.ref} and {data}. Or fix the "
              f"cause and deploy again.", file=sys.stderr)
    log_error("deploy", f"Promotion of {staged_ref} failed after production was switched "
              f"to it", paths, project=project)


def cmd_promote(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name
    from boxmunge.commands.security_regression_guard import (
        OVERRIDE_FLAG, REASON_OPTION, override_reason, regression_override,
    )
    from boxmunge.dns_preflight import FLAG as DNS_PENDING, dns_pending
    from boxmunge.paths import BoxPaths
    parsed = parse_args("promote", args,
                        flags={"--dry-run", "--no-pull", OVERRIDE_FLAG, DNS_PENDING},
                        options={REASON_OPTION}, min_positional=1, max_positional=1)
    project = require_project_name("promote", parsed.positional[0], paths=BoxPaths())
    paths = BoxPaths()
    with (release_pin.from_environment("promote", project),
          owner(), dns_pending(parsed.has(DNS_PENDING)),
          regression_override(paths, project, override_reason("promote", parsed))):
        sys.exit(run_promote(project, paths, dry_run=parsed.has("--dry-run"),
                             pull=not parsed.has("--no-pull")))
