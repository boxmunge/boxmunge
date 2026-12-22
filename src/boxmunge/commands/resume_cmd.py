# SPDX-License-Identifier: Apache-2.0
"""boxmunge resume <project> — bring a paused project back online safely.

A resume starts the digests the project's ledger approved: before the
start, each registry service it approved is pulled as
`<repository>@<approved digest>` (supply_chain.gate.pull_by_digest), never
by its tag, so the image it starts is exactly the approved one, present
again if it was pruned. It fetches no newer image: a fix arrives through
container-update, after the cooldown. A service not yet identified (no
approved digest) is not pulled, and starts on its local image.

--skip-security-checks starts without that pull (a registry outage): the
start still runs the approved digests, from the local image store, so it
is refused before the start when one is not on the box (no start pulls).
"""
from __future__ import annotations

import sys

from boxmunge.cmd_hint import cmd_hint


from boxmunge.commands.confirm import confirm
from boxmunge.bind_sources import BindSourceError
from boxmunge.caddy import prepare_caddy_config
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import (
    ComposeRefused, check_start, compose_up_checked, stale_containers,
)
from boxmunge.compose_up_steps import ComposeUpFailed
from boxmunge.deployed_inventory import (
    InventoryError, load_deployed_inventory, pulled_services,
)
from boxmunge.docker import caddy_reload, DockerError
from boxmunge.docker_containers import local_image
from boxmunge.fileutil import LockError, project_lock
from boxmunge.health_checks.smoke import run_smoke
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.lifecycle import BlockReason, is_blocked, paused_refusal
from boxmunge.log import log_operation, log_error, log_warning
from boxmunge.manifest import load_manifest, ManifestError
from boxmunge.pause import (
    awaiting_deploy, clear_paused_state, is_paused,
    mark_awaiting_deploy, mark_pause_incomplete, pause_incomplete,
    release_restart_policies, stop_again,
)
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.redeploy_hint import redeploy_command
from boxmunge.release_txn import open_install_reason
from boxmunge.state import StateError, read_state, write_state
from boxmunge.supply_chain.gate import PullError, pull_by_digest
from boxmunge.supply_chain.ledger import read_ledger
from boxmunge.supply_chain.refs import parse_image_ref


def _services_to_pull(project_name: str, paths: BoxPaths
                      ) -> tuple[dict[str, str], tuple[str, ...]]:
    """({service: `<repository>@<approved digest>`} a resume pulls, the
    services not yet identified it does not). Both are among the services
    `up` starts from a registry image (deployed_inventory.pulled_services);
    a service pinned to an autofix image runs its pin, which is not one.
    Raises InventoryError, or StateError for a ledger that cannot be read."""
    inventory = load_deployed_inventory(
        paths.project_dir(project_name), _compose_files(project_name, paths), project_name,
    )
    ledger = read_ledger(paths, project_name)
    refs: dict[str, str] = {}
    unidentified: list[str] = []
    for name in sorted(pulled_services(inventory)):
        entry = ledger.services.get(name)
        if entry is None or entry.approved is None:
            unidentified.append(name)
        else:
            refs[name] = parse_image_ref(entry.repository).by_digest(entry.approved.digest)
    return refs, tuple(unidentified)


def _refuse_unless_resumable(project_name: str, paths: BoxPaths) -> bool:
    """Print why and return False unless the project is paused, not quarantined."""
    # Pause-resume must NOT silently un-quarantine. Lifting CVE quarantine
    # has its own dedicated command path (`boxmunge security resume`)
    # which re-scans before lifting. is_blocked() returns QUARANTINED
    # first if both states exist (quarantine wins), so the refuse
    # message is the security one.
    block = is_blocked(project_name, paths)
    if block and block.reason in (BlockReason.QUARANTINED, BlockReason.MIGRATING):
        refusal = (paused_refusal(project_name, block) if is_paused(project_name, paths)
                   else block.refuse_message)
        print(f"ERROR: {refusal}", file=sys.stderr)
        return False
    # Positive precondition: this command can only be invoked when the
    # project is paused.
    if not is_paused(project_name, paths):
        print(f"ERROR: Project '{project_name}' is not paused.",
              file=sys.stderr)
        return False
    return True


def _compose_files(project_name: str, paths: BoxPaths) -> list[str]:
    compose_files = ["compose.yml"]
    if paths.project_compose_override(project_name).exists():
        compose_files.append("compose.boxmunge.yml")
    return compose_files


def run_resume(
    project_name: str,
    paths: BoxPaths,
    yes: bool = False,
    skip_security_checks: bool = False,
    no_start: bool = False,
) -> int:
    """Resume a paused project. Returns 0 on success, 1 on failure.

    ``no_start`` (`--no-start`) starts nothing: it hands the pause to the
    next deploy (hand_to_deploy_locked).

    Preconditions are checked before the confirmation prompt (so the
    operator is not asked to confirm something that cannot happen) and
    again under the project lock, which the resume itself holds: a
    quarantine landing while the operator answered the prompt wins.
    """
    project_dir = paths.project_dir(project_name)
    if not project_dir.exists() or not (project_dir / "manifest.yml").exists():
        print(f"ERROR: Project not found: {project_name}", file=sys.stderr)
        return 1
    if no_start:
        try:
            with project_lock(project_name, paths):
                return hand_to_deploy_locked(project_name, paths)
        except LockError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
    if not _refuse_unless_resumable(project_name, paths):
        return 1

    if not yes:
        try:
            pull_image_services, _ = _services_to_pull(project_name, paths)
        except (InventoryError, StateError) as e:
            print(f"ERROR: cannot read the project's services: {e}", file=sys.stderr)
            return 1
        print(f"This will resume '{project_name}':")
        if skip_security_checks:
            print("  - SKIPPING the pull of the approved digests (--skip-security-checks set)")
        elif pull_image_services:
            print("  - Pull the approved digests (no newer image)")
        else:
            print("  - No approved digests to pull")
        print("  - Start containers")
        print("  - Restore Caddy routing + run smoke test")
        if not confirm("resume"):
            return 1

    try:
        with project_lock(project_name, paths):
            rc, smoke_failure = resume_locked(
                project_name, paths, skip_security_checks,
            )
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    # Alert after releasing the lock: Pushover is a network call.
    if smoke_failure is not None:
        alert_smoke_failed(project_name, paths, smoke_failure)
    return rc


def resume_locked(
    project_name: str, paths: BoxPaths, skip_security_checks: bool, *, expected_images=None,
) -> tuple[int, str | None]:
    """Bring the project back online. Caller holds the project lock.

    Returns the exit code and, if the post-resume smoke test failed, its
    message, so the caller can alert after releasing the lock.
    """
    if not _refuse_unless_resumable(project_name, paths):
        return 1, None
    install = open_install_reason(paths, project_name)
    if install is not None:
        print(f"ERROR: {project_name} cannot be resumed while its install is open "
              f"(nothing may start production but the install): {install}. Those are "
              f"refused while it is paused: run `{cmd_hint(f'resume {project_name} --no-start')}` "
              f"first, which hands the pause to the install's deploy.",
              file=sys.stderr)
        return 1, None
    try:
        manifest = load_manifest(paths.project_manifest(project_name))
    except ManifestError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1, None
    # The start runs this release's overlay, so it is regenerated first and
    # the checks below see what will run (it may mount differently from the
    # one the project was paused on).
    try:
        prepare_compose_override(paths, manifest, component="resume")
    except (OSError, ValueError, DockerError, BindSourceError) as e:
        print(f"ERROR: cannot regenerate the compose overlay: {e}. "
              f"{_deploy_hint(project_name, paths)}", file=sys.stderr)
        log_error("resume", f"Overlay regeneration failed: {e}", paths, project=project_name)
        return 1, None
    compose_files = _compose_files(project_name, paths)

    # Check compose.yml and the bind sources BEFORE any container action. A
    # hostile compose.yml introduced while the project was paused must not
    # survive even an image pull or the release of its restart policies
    # (audit A-NEW-1); the start below runs on this check only while every
    # file it read is unchanged, and checks again otherwise. Containers made before
    # the own-file rules are recreated from the checked files, not refused:
    # resume is the pause's only exit, and a deploy (the other way to
    # replace them) is refused while the project is paused.
    try:
        stale = stale_containers(paths, project_name, component="resume",
                                 compose_files=compose_files)
        recreate = stale is not None
        checked = check_start(paths, project_name, component="resume",
                              compose_files=compose_files, deploying=recreate)
    except ComposeRefused as e:
        # Exit code 3 reserved for compose hardening rejections (audit H-N2).
        print(f"ERROR: {e} {_deploy_hint(project_name, paths)}", file=sys.stderr)
        return 3, None
    except DockerError as e:
        print(f"ERROR: cannot inspect the project's containers: {e}", file=sys.stderr)
        log_error("resume", f"Container inspection failed: {e}", paths, project=project_name)
        return 1, None
    if recreate:
        print(f"  Its containers were made before the current mount rules: {stale}")
        print("  Recreating them from the deployed files instead of starting them again.")
        log_warning("resume", f"Recreating containers made before the mount rules: {stale}",
                    paths, project=project_name)

    if expected_images is not None:
        from boxmunge.resume_plan import images
        try:
            if images(project_name, paths) != expected_images:
                raise ValueError("Approved resume images changed. Nothing was started; request a new action.")
        except (ValueError, DockerError, StateError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1, None
    # Pull the approved digests (unless overridden), never a tag.
    if not _pull_approved(project_name, paths, skip_security_checks):
        return 1, None

    # Start containers, then give back the restart policies the pause held:
    # until the start has run they stay held, so nothing a failed start
    # leaves behind comes back on a Docker restart.
    print("  Starting containers...")
    try:
        compose_up_checked(paths, project_name, component="resume",
                           compose_files=compose_files, deploying=recreate,
                           force_recreate=recreate, earlier=checked)
    except DockerError as e:
        print(f"ERROR: compose up failed: {e}", file=sys.stderr)
        log_error("resume", f"compose up failed: {e}", paths,
                  project=project_name)
        if isinstance(e, ComposeUpFailed):
            _stop_again(project_name, paths)
        print(f"  {_deploy_hint(project_name, paths)}", file=sys.stderr)
        return 1, None
    try:
        release_restart_policies(project_name, paths)
    except DockerError as e:
        print(f"ERROR: {project_name} runs, but its containers' restart policies could not "
              f"be given back ({e}): a Docker restart will not restart them. Deploy it "
              f"again, or set them with `docker update --restart`.", file=sys.stderr)
        log_error("resume", f"Restart policies not given back: {e}", paths,
                  project=project_name)

    # Restore Caddy site config from manifest (regenerated).
    print("  Restoring Caddy routing...")
    try:
        prepare_caddy_config(paths, manifest)
        caddy_reload(paths.caddy, paths.state)
    except (DockerError, OSError) as e:
        print(f"ERROR: Caddy restore failed: {e}", file=sys.stderr)
        log_error("resume", f"Caddy restore failed: {e}", paths,
                  project=project_name)
        return 1, None

    # Smoke test.
    print("  Running smoke test...")
    smoke_ok, smoke_msg = run_smoke(project_name, paths)
    if not smoke_ok:
        # Smoke failed. Leave project up, alert, log, but proceed.
        print(f"  WARN: Smoke test failed: {smoke_msg}")
        log_warning("resume", f"Smoke failed after resume: {smoke_msg}",
                    paths, project=project_name)

    # Clear paused state (regardless of smoke outcome — project is
    # no longer paused, just possibly unhealthy).
    clear_paused_state(project_name, paths)

    # Bump last_started_at so the health-check grace window kicks in.
    # The 1-second race between resume completion and the container
    # becoming responsive used to surface as a transient FAILING status.
    from datetime import datetime, timezone
    deploy_state_path = paths.project_deploy_state(project_name)
    deploy_state = read_state(deploy_state_path)
    deploy_state["last_started_at"] = datetime.now(timezone.utc).isoformat()
    write_state(deploy_state_path, deploy_state)

    log_operation("resume", "Project resumed", paths,
                  project=project_name,
                  detail={"smoke_ok": smoke_ok, "smoke_msg": smoke_msg})

    print(f"Project '{project_name}' resumed.")
    suffix = f" — {smoke_msg}" if not smoke_ok else ""
    print(f"  Smoke: {'PASS' if smoke_ok else 'FAIL'}{suffix}")
    return 0, (None if smoke_ok else smoke_msg)


def _pull_approved(project_name: str, paths: BoxPaths, skip_pull: bool) -> bool:
    """Pull each approved digest the start runs (none with `skip_pull`, the
    --skip-security-checks flag). False, having said why, when the start
    must not go ahead: the services cannot be read, a pull failed, or with
    `skip_pull` an approved image is not on the box (no start pulls)."""
    try:
        refs, unidentified = _services_to_pull(project_name, paths)
        missing = [svc for svc, ref in refs.items() if local_image(ref) is None]
    except (InventoryError, StateError, DockerError) as e:
        print(f"ERROR: cannot read the project's services: {e}", file=sys.stderr)
        log_error("resume", f"Inventory failed: {e}", paths, project=project_name)
        return False
    for svc in unidentified:
        print(f"  {svc} is not yet identified (no approved digest): it starts on its local "
              f"image, and the nightly container-update identifies it.")
    absent = (f"{', '.join(missing)}'s approved image is not on the box; the registry must "
              f"answer: run `resume {project_name}` again then.")
    if skip_pull:
        if missing:
            print(f"ERROR: {absent}", file=sys.stderr)
            log_error("resume", absent, paths, project=project_name)
            return False
        return True
    if refs:
        print("  Pulling the approved digests...")
    try:
        for ref in refs.values():
            pull_by_digest(ref)
    except PullError as e:
        print(f"ERROR: Image pull failed: {e}", file=sys.stderr)
        print(f"       {absent}" if missing else
              "       Every approved image is on the box: --skip-security-checks resumes "
              "on them without the pull.", file=sys.stderr)
        log_error("resume", f"Image pull failed: {e}", paths, project=project_name)
        return False
    return True


def _deploy_hint(project_name: str, paths: BoxPaths) -> str:
    """For a refusal whose remedy is a deploy, which a pause refuses."""
    return (f"It stays paused. If only a deploy can fix this: `{cmd_hint(f'resume {project_name} --no-start')}`, "
            f"then `{cmd_hint(redeploy_command(paths, project_name))}` (or "
            f"`{cmd_hint('prod-deploy ' + project_name)}` of an upload).")


def _stop_again(project_name: str, paths: BoxPaths) -> None:
    """The up failed part-way: what it started is stopped again, held, as
    the pause left it (pause.stop_again). If that fails, the pause is marked
    incomplete for `pause` to finish."""
    try:
        stop_again(project_name, paths)
    except DockerError as e:
        mark_pause_incomplete(project_name, paths)
        print(f"ERROR: stopping what the failed start started, or holding its restart "
              f"policies, failed: {e}. It may be running behind its maintenance page; run "
              f"`{cmd_hint(f'pause {project_name}')}` to finish the pause.", file=sys.stderr)
        log_error("resume", f"Not stopped again after a failed start: {e}", paths,
                  project=project_name)
        return
    print(f"  What the failed start started was stopped again; {project_name} stays paused.",
          file=sys.stderr)


def hand_to_deploy_locked(project_name: str, paths: BoxPaths) -> int:
    """`resume --no-start`: start nothing, and hand the pause to the next
    deploy (pause.awaiting_deploy, commands/deploy_handover). For a project
    resume cannot start and only a deploy can repair. It stays paused for
    everything else until that deploy starts it. A quarantined project's
    deploy is scanned first (quarantine_gate). Caller holds the lock."""
    block = is_blocked(project_name, paths)
    if block is not None and block.reason is BlockReason.MIGRATING:
        print(f"ERROR: {block.refuse_message}", file=sys.stderr)
        return 1
    if not is_paused(project_name, paths):
        print(f"ERROR: Project '{project_name}' is not paused.", file=sys.stderr)
        return 1
    install = open_install_reason(paths, project_name)
    # An unfinished pause is finished by pausing again, which an open install
    # refuses: then only its install's deploy can end it.
    if pause_incomplete(project_name, paths) and install is None:
        print(f"ERROR: Pausing '{project_name}' did not finish, so it may still be serving. "
              f"Run `{cmd_hint(f'pause {project_name}')}` to finish it first, or "
              f"`{cmd_hint(f'resume {project_name}')}`.", file=sys.stderr)
        return 1
    if not awaiting_deploy(project_name, paths):
        mark_awaiting_deploy(project_name, paths)
        log_operation("resume", "Pause handed to the next deploy (--no-start)", paths,
                      project=project_name)
    scanned = (" (its images are scanned first; a clean deploy also lifts the CVE "
               "quarantine)" if is_quarantined(project_name, paths) else "")
    then = (f"Finish its open install{scanned}: {install}" if install is not None else
            f"Deploy it: `boxmunge {redeploy_command(paths, project_name)}`, "
            f"`{cmd_hint('prod-deploy ' + project_name)}` of an upload, or `promote "
            f"{project_name}`{scanned}")
    print(f"'{project_name}' was not started. It stays down behind its maintenance page, "
          f"with its containers stopped, until the next deploy (or rollback) starts it, "
          f"which ends the pause. {then}.")
    return 0


def alert_smoke_failed(project_name: str, paths: BoxPaths, smoke_msg: str) -> None:
    notify(
        paths, "boxmunge resume: smoke failed",
        f"{project_name} resumed but smoke test failed: {smoke_msg}",
        component="resume", project=project_name,
    )


def cmd_resume(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, require_project_name, usage_error
    parsed = parse_args(
        "resume", args, flags={"--yes", "--skip-security-checks", "--no-start"},
        min_positional=1, max_positional=1,
    )
    project = require_project_name("resume", parsed.positional[0], paths=BoxPaths())
    yes = parsed.has("--yes")
    skip_security_checks = parsed.has("--skip-security-checks")

    paths = BoxPaths()
    if parsed.has("--no-start") and skip_security_checks:
        usage_error("resume", "--no-start starts nothing, so it takes no --skip-security-checks")
    sys.exit(run_resume(project, paths, yes=yes,
                        skip_security_checks=skip_security_checks,
                        no_start=parsed.has("--no-start")))
