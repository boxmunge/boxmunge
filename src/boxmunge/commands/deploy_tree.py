# SPDX-License-Identifier: Apache-2.0
"""deploy_tree_locked: install a release tree in production, inside an
install transaction (release_txn).

The same core runs a bundle deploy and a promote (whose tree is the
staged slot); a git deploy (commands/git_deploy.py) shares its switch and
its left-open report. The phases and what happens at each failure point are the
spec's closing table: a failed keep closes the transaction with nothing
changed; a failed install, hook or config generation leaves it open (rerun,
--abandon before hook_started, rollback from hook_started on, or a
different deploy), and so does a start that stops before `compose up` ran
(deploy.NotStarted: no container changed, nothing was recorded); once
replace_release returns, it is closed whatever the result. A rerun of the same source and ref resumes from the recorded phase,
reusing the recorded snapshot. While a release is staged, a new install
(fresh or fix-forward) first proves itself disjoint from staging (D8).
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from boxmunge.commands.deploy import NotStarted, replace_release, run_pre_deploy_hook
from boxmunge.commands.deploy_steps import snapshot_live_release
from boxmunge.commands.deploy_window import (
    WINDOW_ERRORS, candidate_tree_writes, installed_writes, refuse_before_install, refusal,
    window_failed,
)
from boxmunge.commands.deploy_window_git import installed_leftovers, leftover_refusal
from boxmunge.commands.release_config import (
    ReleaseDecision, decide_release_users, generate_release_config,
)
from boxmunge.commands.quarantine_gate import (
    keep_quarantined, manifest_in_force, require_unchanged,
)
from boxmunge.crashpoint import crash_point
from boxmunge.docker_run import DockerError
from boxmunge.data_dirs import ReleaseStateError, SetAsideError, log_kept, set_aside_announcer
from boxmunge.intake import IntakeError, report_refusal, validate_release_tree
from boxmunge.log import log_error
from boxmunge.name_clash import log_told, reworded, told
from boxmunge.release import (
    install_release, live_ref, load_previous_release, mark_live, sync_release_code,
)
from boxmunge.release_keep import (
    ensure_kept_pairing, keep_previous_release_txn, restore_superseded,
)
from boxmunge.release_target import DeployRefused
from boxmunge.release_txn import (
    InstallTxn, advance, close_txn, command_for, load_txn, open_txn, options_text,
    rewind_install, rollback_refused, stale_reason, start_refusal, supersede_txn,
)
from boxmunge.staged_release import has_slot, sweep_debris
from boxmunge.staging_isolation import StagingIsolationError, check_install_isolation
from boxmunge.supply_chain.release_digests import ReleaseDigests

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


@dataclass(frozen=True)
class TreeDeploy:
    tree: Path | None          # the release to install; None resumes from the project dir
    ref: str
    source: str                # "bundle" | "staged"
    manifest: dict
    staged_id: str | None = None
    component: str = "deploy"
    no_snapshot: bool = False
    pull: bool = field(kw_only=True)  # build with --pull (commands/deploy_build)
    on_installed: Callable[[], None] | None = None   # after the code is in place
    on_switched: Callable[[int], None] | None = None  # after replace_release returns
    # A quarantined project's manifest before this install replaced it; set by
    # _fresh only (a resumed install has already replaced it).
    previous_manifest: dict | None = None
    # The digests the release recorded (a promote's staged slot): run
    # exactly, never resolved again.
    recorded: ReleaseDigests | None = None
    # The release was judged against the live containers' read-write mounts
    # before this run installed anything (deploy_window): the build needs no
    # second look, only the hook.
    checked: bool = False
    # A git install's repo/ directories the replaced release mounted
    # read-write (deploy_window_git): untracked files there refuse the hook.
    retired: tuple[str, ...] = ()


def deploy_tree_locked(project_name: str, paths: BoxPaths, req: TreeDeploy) -> int:
    """The tree-deploy core. Caller holds the project lock; never takes it."""
    try:
        sweep_debris(paths, project_name)
        txn = load_txn(paths, project_name)
        if txn is not None and not stale_reason(paths, project_name, txn):
            ensure_kept_pairing(paths, project_name, txn)
    except (OSError, ReleaseStateError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if txn is not None:
        stale = stale_reason(paths, project_name, txn)
        if stale or txn.abandoning:
            print(f"ERROR: {start_refusal(paths, project_name, txn, stale)}.", file=sys.stderr)
            return 1
    if req.tree is not None:
        command = command_for(project_name, req.source, req.ref)
        try:
            found = candidate_tree_writes(paths, project_name, req.tree, req.manifest)
        except WINDOW_ERRORS as e:
            return window_failed(command, e)
        if found:
            return refuse_before_install(project_name, paths, req.component, txn,
                                         refusal(req.ref, command, found))
        req = replace(req, checked=True)
    if txn is not None:
        if (txn.source, txn.ref, txn.staged_id) == (req.source, req.ref, req.staged_id):
            return _resume(project_name, paths, req, txn)
        return _fix_forward(project_name, paths, req, txn)
    return _fresh(project_name, paths, req)


def _installed_refused(project_name: str, paths: BoxPaths, req: TreeDeploy,
                       txn: InstallTxn) -> int | None:
    """The release in the project directory judged again, before its build
    or hook (deploy_window; and a git checkout's leftovers,
    deploy_window_git): the exit code of a refusal (reported, the install
    sent back to install its files again), or None."""
    command = command_for(project_name, req.source, req.ref)
    hook_ran, switched = txn.reached("hook_started"), txn.reached("switching")
    try:
        found = installed_writes(paths, project_name, req.manifest)
        leftovers = [] if found else installed_leftovers(paths, project_name, req.retired)
    except WINDOW_ERRORS as e:
        why = f"checking its running containers' read-write mounts failed: {e}"
    else:
        if not found and not leftovers:
            return None
        message = (refusal(req.ref, command, found, installed=True, hook_ran=hook_ran,
                           switched=switched)
                   if found else leftover_refusal(
                       req.ref, command, paths.project_dir(project_name) / "repo",
                       leftovers, req.retired))
        print(f"ERROR: {message}", file=sys.stderr)
        log_error(req.component, message, paths, project=project_name)
        why = ("a running container can change what it runs (above)" if found else
               "files its commit does not have lie where a container could write (above)")
    if switched:  # past what installing again can undo
        return report_left_open(project_name, paths, txn, req,
                                why + "; it reached its switch, so it is not installed again")
    try:
        txn = rewind_install(paths, project_name, txn)
        why += ("; its hook ran before, so its files are not run again until they are "
                "installed again" if hook_ran else
                "; its files are installed again on the next run")
    except (OSError, ReleaseStateError) as e:
        why += f"; recording that its files must be installed again failed: {e}"
    return report_left_open(project_name, paths, txn, req, why)


def _prove_disjoint(project_name: str, paths: BoxPaths, req: TreeDeploy) -> bool:
    """D8: while a release is staged, production's next release must share
    nothing with staging. Checked before the transaction commits."""
    if req.tree is None:
        if not has_slot(paths, project_name):
            return True
        print(f"ERROR: An install of {req.ref} without a release tree cannot be proved "
              f"apart from the staged release. This should be unreachable (stage is "
              f"refused while an install is open). Nothing was changed; unstage "
              f"{project_name} first.", file=sys.stderr)
        return False
    try:
        check_install_isolation(paths, project_name, req.tree, req.manifest)
    except (StagingIsolationError, OSError) as e:
        print(f"ERROR: {e}\n  Nothing was changed. {_disjoint_advice(req)}", file=sys.stderr)
        return False
    return True


def _disjoint_advice(req: TreeDeploy) -> str:
    # Unstaging would drop the very release a promote installs.
    if req.source == "staged":
        return ("The staged release itself conflicts with staging: stage a fixed "
                "release, then promote it.")
    return "Fix the release, or unstage first."


def _fresh(project_name: str, paths: BoxPaths, req: TreeDeploy) -> int:
    if not _prove_disjoint(project_name, paths, req):
        return 1
    return _open(project_name, paths, replace(
        req, previous_manifest=manifest_in_force(paths, project_name)))


def _open(project_name: str, paths: BoxPaths, req: TreeDeploy) -> int:
    deployed = (paths.project_dir(project_name) / "manifest.yml").exists()
    try:
        replaced = live_ref(paths, project_name) if deployed else None
    except ReleaseStateError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    snapshot = snapshot_live_release(project_name, paths, req.no_snapshot) if deployed else None
    crash_point("txn.before_open")
    txn = open_txn(paths, project_name, source=req.source, ref=req.ref,
                   replaced_ref=replaced, staged_id=req.staged_id, snapshot=snapshot or "")
    crash_point("txn.committed")
    return _keep(project_name, paths, req, txn)


def _keep(project_name: str, paths: BoxPaths, req: TreeDeploy, txn: InstallTxn) -> int:
    if txn.replaced_ref is not None:
        try:
            restore_superseded(paths, project_name, txn)  # a resume from committed
            keep_previous_release_txn(paths, project_name, txn, req.tree)
        except (OSError, ReleaseStateError) as e:
            restore_superseded(paths, project_name, txn)
            close_txn(paths, project_name, txn)
            changed = ("Only the old contents named above were moved; nothing else"
                       if isinstance(e, SetAsideError) else "Nothing")
            print(f"ERROR: Keeping the previous release failed: {e}\n  {changed} in the "
                  f"project was changed. Deploy again once the cause is fixed.",
                  file=sys.stderr)
            log_error(req.component, f"Keeping the previous release failed: {e}",
                      paths, project=project_name)
            return 1
    txn = advance(paths, project_name, txn, "previous_kept")
    crash_point("txn.previous_kept")
    return _install(project_name, paths, req, txn)


def _install(project_name: str, paths: BoxPaths, req: TreeDeploy, txn: InstallTxn) -> int:
    if req.tree is not None:
        try:
            kept = install_release(req.tree, paths.project_dir(project_name),
                                   set_aside_announcer(paths, project_name, req.component))
            mark_live(paths, project_name, req.ref)
            log_kept(paths, project_name, kept, req.component)
            sync_release_code(paths.project_dir(project_name))
        except (OSError, ValueError) as e:
            return report_left_open(project_name, paths, txn, req,
                                    f"installing the release failed: {e}")
    elif not txn.reached("installed"):
        return report_left_open(project_name, paths, txn, req,
                                f"the release {req.ref} is no longer available to install, "
                                f"and its install had not finished")
    if not txn.reached("installed"):
        txn = advance(paths, project_name, txn, "installed")
    crash_point("txn.installed")
    if req.on_installed is not None:
        req.on_installed()
    # Before the hook: a refusal (users, or a quarantined project's scan)
    # leaves the install abandonable.
    decision = _decide(project_name, paths, req, txn)
    if isinstance(decision, int):
        return decision
    return switch_and_close(project_name, paths, req, txn, decision)


def _decide(project_name: str, paths: BoxPaths, req: TreeDeploy,
            txn: InstallTxn) -> ReleaseDecision | int:
    """The release's users (and, for a quarantined project, its scan's
    clearance), or the exit code of a refusal (reported). First of all, no
    live container may be able to change what the release runs
    (deploy_window)."""
    if not req.checked:
        refused = _installed_refused(project_name, paths, req, txn)
        if refused is not None:
            return refused
    try:
        return decide_release_users(project_name, paths, req.manifest, req.component,
                                    req.previous_manifest, pull=req.pull,
                                    recorded=req.recorded)
    except DeployRefused as e:
        print(f"ERROR: {req.ref} cannot start as it is:\n{e}", file=sys.stderr)
        log_error(req.component, f"{req.ref} cannot start as it is: {e}", paths,
                  project=project_name)
        return report_left_open(project_name, paths, txn, req, "it cannot start as it is (the "
                                "problems above say what to change); nothing has run",
                                rerun=False)
    except DockerError as e:
        return report_left_open(project_name, paths, txn, req,
                                f"building its images failed: {e}")


def switch_and_close(project_name: str, paths: BoxPaths, req: TreeDeploy, txn: InstallTxn,
                     decision: ReleaseDecision | None = None) -> int:
    """From installed: the users (`decision`, made before the hook, or
    made here first), the hook (unless resuming at switching), configs,
    replace_release, then close."""
    if decision is None:
        decided = _decide(project_name, paths, req, txn)
        if isinstance(decided, int):
            return decided
        decision = decided
    resumed_switch = txn.reached("switching")
    if not resumed_switch:
        refused = _installed_refused(project_name, paths, req, txn)  # a container restarted
        if refused is not None:
            return refused
        if not txn.reached("hook_started"):
            txn = advance(paths, project_name, txn, "hook_started")
        crash_point("txn.hook_started")
        print(f"Deploying {project_name} (ref: {req.ref})...")
        rc = run_pre_deploy_hook(project_name, paths, req.manifest)
        if rc != 0:
            return report_left_open(project_name, paths, txn, req, "the pre-deploy hook failed",
                                    rc)
    try:
        generate_release_config(project_name, paths, req.manifest, req.component,
                                decision.users, decision.digests)
    except DeployRefused as e:
        # Identity setup, app keys or a security check refused the release: each problem names its fix.
        print(f"ERROR: {req.ref} was refused:\n{e}", file=sys.stderr)
        log_error(req.component, f"{req.ref} was refused: {e}", paths, project=project_name)
        if decision.clearance is not None:
            keep_quarantined(paths, project_name)
        return report_left_open(project_name, paths, txn, req,
                                "it was refused (the problems above say what to change)")
    except (OSError, ValueError) as e:
        if decision.clearance is not None:
            keep_quarantined(paths, project_name)
        return report_left_open(project_name, paths, txn, req,
                                f"generating its configs failed: {e}")
    if decision.clearance is not None:
        try:
            require_unchanged(paths, decision.clearance)
        except DeployRefused as e:
            print(f"ERROR: {e}", file=sys.stderr)
            keep_quarantined(paths, project_name)
            return report_left_open(project_name, paths, txn, req,
                                    "it no longer starts the images that were scanned")
    if not resumed_switch:
        txn = advance(paths, project_name, txn, "switching")
    else:
        print(f"Finishing the install of {req.ref} from its switch: its pre-deploy hook has "
              f"run (and its containers may have started), so the hook is not run again "
              f"and no new snapshot is taken.")
    crash_point("txn.switching")
    try:
        rc = replace_release(project_name, paths, req.manifest, req.ref, txn.snapshot or None,
                             component=req.component, txn=txn.id,
                             replaced_ref=txn.replaced_ref, clearance=decision.clearance,
                             digests=decision.digests, strict=True)
    except NotStarted as e:
        return report_left_open(project_name, paths, txn, req,
                                f"its start stopped before `compose up` ran: {e}")
    crash_point("txn.replaced")
    # on_switched must stay the first write after replace_release returns:
    # nothing durable separates the two, so a crash before it is a crash
    # inside replace_release (resumed from switching), and promote's
    # `retired` write in it is the record that the switch ended.
    if req.on_switched is not None:
        req.on_switched(rc)
    crash_point("txn.switched")
    close_txn(paths, project_name, txn)
    return rc


def report_left_open(project_name: str, paths: BoxPaths, txn: InstallTxn, req: TreeDeploy,
                     given: str, rc: int = 1, *, rerun: bool = True) -> int:
    # DockerError messages end with their own full stop
    why = reworded(lambda word: word(given).rstrip().removesuffix("."))
    options = options_text(project_name, txn, rerun=rerun,
                           rollback_refused=rollback_refused(paths, project_name))
    print(f"ERROR: The install of {req.ref} stopped at {txn.phase}: {told(why)}. This attempt "
          f"did not start or change production's containers, and other starts of "
          f"{project_name} are refused until this install is finished: {options}.",
          file=sys.stderr)
    log_told(log_error, req.component, [reworded(
        lambda word: f"Install of {req.ref} left open at {txn.phase}: {word(why)}")],
        paths, project_name)
    return rc


def _resume(project_name: str, paths: BoxPaths, req: TreeDeploy, txn: InstallTxn) -> int:
    print(f"Resuming the install of {req.ref} from {txn.phase}; the snapshot taken "
          f"before it ({txn.snapshot or 'none'}) is reused.")
    if txn.phase == "committed":
        return _keep(project_name, paths, req, txn)
    if txn.phase == "switching":
        return switch_and_close(project_name, paths, req, txn)
    return _install(project_name, paths, req, txn)


def _fix_forward(project_name: str, paths: BoxPaths, req: TreeDeploy,
                 old: InstallTxn) -> int:
    """A different deploy over an open install (spec: fix-forward). The
    isolation proof comes first: a refused deploy leaves the open install
    exactly as it was."""
    if not _prove_disjoint(project_name, paths, req):
        return 1
    if old.source == "rollback":
        return _over_rollback(project_name, paths, req, old)
    if not old.reached("previous_kept"):
        print(f"Closing the unfinished install of {old.ref} (nothing was installed); "
              f"deploying {req.ref} instead.")
        restore_superseded(paths, project_name, old)
        close_txn(paths, project_name, old)
        return _open(project_name, paths, req)
    print(f"Deploying {req.ref} over the unfinished install of {old.ref}. The rollback "
          f"target stays {old.replaced_ref or 'none (first deploy)'}, paired with "
          f"{old.snapshot or 'no data snapshot'}; no new snapshot is taken.")
    txn = supersede_txn(paths, project_name, old, source=req.source, ref=req.ref,
                        replaced_ref=old.replaced_ref, staged_id=req.staged_id,
                        snapshot=old.snapshot, phase="previous_kept")
    ensure_kept_pairing(paths, project_name, txn)
    return _install(project_name, paths, req, txn)


def _over_rollback(project_name: str, paths: BoxPaths, req: TreeDeploy,
                   old: InstallTxn) -> int:
    """Superseding a rollback: its target (still in previous/) becomes this
    deploy's replaced release. Before data_restored the data is still the
    failed release's, so the target's own snapshot pairs with it; from
    data_restored on a new snapshot is taken."""
    target = load_previous_release(paths, project_name)
    if target is None:
        print(f"ERROR: The interrupted rollback of {project_name} has no target left in "
              f".releases/previous/; rerun 'rollback {project_name}' or inspect it.",
              file=sys.stderr)
        return 1
    snapshot = (snapshot_live_release(project_name, paths, req.no_snapshot) or ""
                if old.reached("data_restored") else old.snapshot)
    # Recorded first, then paired: a crash between the two is repaired by
    # ensure_kept_pairing before anything reads the rollback target.
    txn = supersede_txn(paths, project_name, old, source=req.source, ref=req.ref,
                        replaced_ref=target.ref, staged_id=req.staged_id,
                        snapshot=snapshot, phase="previous_kept")
    ensure_kept_pairing(paths, project_name, txn)
    return _install(project_name, paths, req, txn)


def _names(project_name: str, ref: str | None, txn_ref: str) -> bool:
    if ref is None:
        return True
    wanted = ref.removesuffix(".tar.gz")
    return wanted == txn_ref or txn_ref.removeprefix(f"{project_name}-").startswith(wanted)


def bundle_resume_problem(project_name: str, paths: BoxPaths, txn: InstallTxn,
                          ref: str | None) -> str | None:
    """Why `prod-deploy` without a bundle cannot resume ``txn``, or None.
    Only a bundle install whose code is in place (live.json names it) can
    resume from the project dir."""
    stale = stale_reason(paths, project_name, txn)
    if stale or txn.abandoning or txn.source != "bundle" \
            or not _names(project_name, ref, txn.ref):
        return start_refusal(paths, project_name, txn, stale)
    if not txn.reached("installed"):
        return (f"The install of {txn.ref} cannot be resumed: its bundle is no longer in "
                f"the inbox and the install had not finished (phase {txn.phase}). Upload "
                f"{txn.ref}.tar.gz again and rerun "
                f"'prod-deploy {project_name} --ref {txn.ref}'; or "
                f"{options_text(project_name, txn, rerun=False)}")
    try:
        installed = live_ref(paths, project_name)
    except ReleaseStateError as e:
        return str(e)
    if installed != txn.ref:
        return (f"The install of {txn.ref} cannot be resumed from the project dir: "
                f"live.json names {installed}. {options_text(project_name, txn, rerun=False)}")
    return None


def resume_without_bundle(project_name: str, paths: BoxPaths, txn: InstallTxn,
                          ref: str | None, component: str, *, pull: bool) -> int:
    """`prod-deploy` found no bundle while an install is open: a bundle
    install that reached `installed` resumes from the project dir."""
    problem = bundle_resume_problem(project_name, paths, txn, ref)
    if problem:
        print(f"ERROR: {problem}.", file=sys.stderr)
        return 1
    try:
        manifest = validate_release_tree(paths.project_dir(project_name), project_name,
                                         paths, component)
    except IntakeError as e:
        return report_refusal(e)
    return deploy_tree_locked(project_name, paths, TreeDeploy(
        tree=None, ref=txn.ref, source="bundle", manifest=manifest, component=component,
        pull=pull))
