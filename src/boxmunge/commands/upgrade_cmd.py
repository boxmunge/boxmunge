# SPDX-License-Identifier: Apache-2.0
"""boxmunge upgrade -- single command for platform updates.

Flow: stash -> migrate manifests and regenerate configs (per project) ->
reload Caddy -> restart projects -> self-test -> health -> report.

Dispatch modes:
  --dry-run   render migrated manifests + configs in memory; writes nothing
  --apply     migrate/regen/reload/restart/version-write, adopt the
              snapshots taken before signing, then start the timers (shim
              handles stash, health, rollback)
  (default)   full five-step flow with stash, self-test, and health check,
              when run directly. An upgrade through the shim (the deploy
              shell's `upgrade`, auto-update) uses --apply: no self-test
"""

import subprocess
import sys

from boxmunge.state import StateError

from boxmunge.backup_adopt import adopt_at_upgrade
from boxmunge.commands.health_cmd import run_health
from boxmunge.commands.self_test_cmd import run_self_test
from boxmunge.self_test_record import UPGRADE
from boxmunge.commands.upgrade_report import check_upgrade
from boxmunge.commands.upgrade_steps import (
    ManifestMigration,
    Regeneration,
    Restart,
    UpgradeGateError,
    git_ownership_warnings,
    restart_projects,
)
from boxmunge.commands.upgrade_notify import (
    notify_locked_skips, notify_refused,
)
from boxmunge.commands.retention_apply_cmd import print_outcome
from boxmunge.config import ConfigError
from boxmunge.fs_walk import running_as_root
from boxmunge.log_bounds.apply import run as run_log_bounds
from boxmunge.deploy_dirs import prepare_deploy_dirs
from boxmunge.docker import caddy_reload, DockerError
from boxmunge import signer_client
from boxmunge.log import log_operation, log_error, log_warning
from boxmunge.manifest import ManifestError
from boxmunge.migration import MigrationError
from boxmunge.host_patching_carry import carry_over_no_auto_updates
from boxmunge.paths import BoxPaths
from boxmunge.signer_client import SignerError
from boxmunge.stash import create_stash, prune_stashes
from boxmunge.upgrade_floor import BelowUpgradeFloor, require_upgrade_floor
from boxmunge.upgrade_exclusions import (
    Exclusions, apply_projects, notify_exclusions, pending_text,
)
from boxmunge.userns.daemon_ctl import ControlError, SystemdTimers
from boxmunge.version import read_installed_version, write_installed_version, get_build_version, parse_version_string
from boxmunge.cmd_hint import cmd_hint


def _run_dry(paths: BoxPaths) -> int:
    """Pre-flight for the shim: render every project's migrated manifest and
    configs in memory. Changes, locks, logs and alerts nothing. Returns 0 if
    --apply would get through migration and regeneration, 1 otherwise."""
    print("boxmunge upgrade --dry-run")
    print("==========================\n")
    try:
        require_upgrade_floor(paths, get_build_version())
    except BelowUpgradeFloor as refusal:
        print(f"  ERROR: {refusal}", file=sys.stderr)
        return 1
    try:
        report = check_upgrade(paths)
    except Exception as e:
        semver, _ = parse_version_string(get_build_version())
        retry = (f"The upgrade shim blocklists this version after a failed dry run: once it "
                 f"is fixed, run `upgrade --clear-blocklist {semver}` from the deploy shell "
                 f"(as supervisor on a box still on a release before 0.13.6: `sudo "
                 f"/opt/boxmunge/bin/boxmunge-upgrade clear-blocklist {semver}`) and retry.")
        print(f"  ERROR: {e}\n  {retry}", file=sys.stderr)
        return 1
    for line in report:
        print(f"  {line.text}")
    print("\nDry-run complete. Nothing was written.")
    return 0


def _gate_failed(paths: BoxPaths, error: Exception) -> int:
    """Report a failed upgrade gate. Non-zero makes the shim roll back."""
    print(f"ERROR: upgrade failed: {error}", file=sys.stderr)
    log_error("upgrade", f"Upgrade failed: {error}", paths)
    return 1


def _migrate_regenerate_reload(
    paths: BoxPaths, step: int, total: int,
) -> tuple[ManifestMigration, Regeneration, Exclusions]:
    """Steps shared by --apply and the full flow. Any failure raises: a
    project left on stale configs, or a Caddy that did not take the new
    ones, is not an upgrade that should report success. Excluded projects
    are reported and alerted, and do not fail it."""
    print(f"[{step}/{total}] Migrating manifests and regenerating configs, project by project...")
    if carry_over_no_auto_updates(paths):
        print("  boxmunge.yml: Docker patching held (host_patching.docker: manual), as this "
              "box was installed with --no-auto-updates")
        log_operation("upgrade", "Docker patching held in boxmunge.yml: the box was "
                      "installed with --no-auto-updates", paths)
    for problem in prepare_deploy_dirs(paths):
        print(f"  WARNING: {problem}", file=sys.stderr)
    migrated, regen, excluded = apply_projects(paths)
    if migrated.written:
        print(f"  Migrated: {', '.join(migrated.written)}")
    if migrated.in_memory:
        print(f"  Update schema_version in the repository's manifest.yml (git): "
              f"{', '.join(migrated.in_memory)}")
    if not (migrated.written or migrated.in_memory):
        print("  No migrations needed (projects left as is are not migrated)."
              if excluded.names() else "  No migrations needed.")
    for advice in migrated.unlinked.values():
        print(f"  WARNING: {advice}", file=sys.stderr)
    for advice in git_ownership_warnings(paths):
        print(f"  WARNING: {advice}", file=sys.stderr)
    print(f"  Regenerated: {len(regen.processed)} project(s)")
    for name, why in sorted(regen.refused.items()):
        print(f"  REFUSED: {name}: {why}")
    if regen.refused:
        print("  Refused projects keep their previous configs and containers and "
              "are not restarted. Fix the cause each line names and redeploy.")
    for name, why in sorted(excluded.left().items()):
        print(f"  LEFT AS IS: {name}: {why}")
    if excluded.busy:
        print(f"  WARNING: Skipped (busy through the wait and a retry; not regenerated): "
              f"{', '.join(excluded.busy)}", file=sys.stderr)
    notify_exclusions(paths, excluded)

    print(f"[{step + 1}/{total}] Reloading Caddy...")
    try:
        caddy_reload(paths.caddy, paths.state)
    except DockerError as e:
        raise UpgradeGateError(f"Caddy reload failed: {e}") from e
    print("  Caddy reloaded.")
    return migrated, regen, excluded


def _restart(paths: BoxPaths, step: int, total: int, refused: dict[str, str],
             excluded: Exclusions) -> Restart:
    print(f"[{step}/{total}] Restarting projects...")
    restart = restart_projects(paths, refused=refused, excluded=excluded.names())
    if restart.restarted:
        print(f"  Restarted: {', '.join(restart.restarted)}")
    if restart.unchanged:
        print(f"  Unchanged (containers kept running): {', '.join(restart.unchanged)}")
    if restart.changes_unknown:
        print(f"  Compose applied (container changes could not be determined): "
              f"{', '.join(restart.changes_unknown)}")
    if restart.skipped_locked:
        print(f"  WARNING: Skipped (locked): {', '.join(restart.skipped_locked)}",
              file=sys.stderr)
    if restart.monitor_stopped:
        print(f"  Not restarted (stopped by the health monitor; use `recover`): "
              f"{', '.join(restart.monitor_stopped)}")
    if refused:
        print(f"  Not restarted (compose refused): {', '.join(sorted(refused))}")
    if restart.start_refused:
        print(f"  Not restarted (start checks refused): {', '.join(restart.start_refused)}")
    if excluded.names():
        print(f"  Not restarted (left as is): {', '.join(sorted(excluded.names()))}")
    notify_locked_skips(paths, restart.skipped_locked)
    notify_refused(paths, refused)
    if restart.failed:
        print(f"  FAILED: {', '.join(restart.failed)}", file=sys.stderr)
    return restart


def _finish(paths: BoxPaths, label: str, migrated: ManifestMigration, regen: Regeneration,
            excluded: Exclusions, restart: Restart, new_version: str) -> int:
    """Record the new version, but only when every project restarted."""
    log_operation(
        "upgrade", label, paths,
        detail={
            "migrated": migrated.written,
            "migrated_in_memory": migrated.in_memory,
            "git_unlinked": sorted(migrated.unlinked),
            "excluded": excluded.by_cause(),
            "compose_applied": restart.succeeded,
            "restarted": restart.restarted,
            "unchanged": restart.unchanged,
            "container_changes_unknown": restart.changes_unknown,
            "skipped_locked": restart.skipped_locked,
            "monitor_stopped": restart.monitor_stopped,
            "refused": sorted(regen.refused),
            "start_refused": restart.start_refused,
            "failed": restart.failed,
        },
    )
    if restart.failed:
        return _gate_failed(paths, UpgradeGateError(
            f"projects failed to restart: {', '.join(restart.failed)}"))
    semver, commit = parse_version_string(new_version)
    write_installed_version(paths, semver, commit)
    return 0


def _start_timers(paths: BoxPaths, step: int, total: int) -> int:
    """The timers and the job runner's path unit, (re)started on this
    release's code. Under the upgrade shim, bootstrap/systemd-units.sh only
    enables them: started before the swap, a new Persistent= timer fires at
    once on the previous release's code and takes the project locks the
    apply needs. A failure makes the shim roll back."""
    print(f"[{step}/{total}] Starting the boxmunge timers...")
    try:
        from boxmunge.plugin_store import heal_installed
        heal_installed(paths, republish_ui=False)  # platform_services republishes once after service refresh
    except Exception as exc:
        from boxmunge.plugin_report import report
        report(paths, [f"Plugin repair did not finish: {type(exc).__name__}: {exc}. The platform upgrade continues; run plugin heal over SSH."])
    try:
        from boxmunge.platform_services import restart
        restart(paths, tolerate_ui_failure=True)
        _repeat_identity_jobs(paths)    # before the timers: they start a health run
        started, disabled = SystemdTimers().restart_enabled()
    except (ControlError, DockerError, subprocess.TimeoutExpired, OSError, ValueError, StateError) as e:
        return _gate_failed(paths, UpgradeGateError(f"refreshing the platform services and timers failed: {e}"))
    print(f"  Started: {', '.join(started) or 'none'}")
    disabled = _without_idle_identity_timers(disabled)
    if disabled:
        print(f"  WARNING: Not started (not enabled): {', '.join(disabled)}", file=sys.stderr)
    _update_dashboard(paths)
    return 0


def _repeat_identity_jobs(paths: BoxPaths) -> None:
    """An identity gate probe or journal run that failed earlier, run once more
    now that the services are on this release: the shim's health check comes next
    and judges what is on record. Never fails the upgrade by itself."""
    from boxmunge.identity.apply_recheck import repeat_failed
    try:
        repeat_failed(paths)
    except Exception as e:  # noqa: BLE001 -- whatever stays on record, health judges
        log_error("identity-recheck", f"upgrade could not repeat the failed identity jobs: {e!r}", paths)
        print(f"  WARNING: the failed identity jobs were not run again ({type(e).__name__}: {e}); "
              f"the upgrade goes on, and health judges what they recorded", file=sys.stderr)


def _without_idle_identity_timers(disabled: list[str]) -> list[str]:
    """The disabled timers worth a warning: the identity timers are disabled
    on purpose while sign-in is off. If systemd cannot say whether it is on,
    every one stays listed, with a note."""
    from boxmunge.health_checks.hardening import IDENTITY_TIMERS, identity_in_use
    if not any(t in IDENTITY_TIMERS for t in disabled):
        return disabled
    try:
        if identity_in_use():
            return disabled
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"  WARNING: could not tell whether sign-in is on ({type(e).__name__}: {e}); "
              f"listing every disabled timer", file=sys.stderr)
        return disabled
    return [t for t in disabled if t not in IDENTITY_TIMERS]


def _update_dashboard(paths: BoxPaths) -> None:
    """The dashboard starter to this release's version (starter_update), on
    this release's code: after an upgrade, and after a rollback's re-apply
    of the older release. The shim holds upgrade.lock, so the health tick's
    retry waits. Never fails the upgrade, whatever goes wrong in it."""
    try:
        from boxmunge.starter_update import update
        outcome = update(paths)
    except Exception as e:  # noqa: BLE001 -- a dashboard update must never roll back an upgrade
        log_error("dashboard-update", f"upgrade could not check the dashboard: {e!r}", paths)
        print(f"  WARNING: the dashboard update did not run ({type(e).__name__}: {e}); the upgrade "
              f"goes on and the health tick retries it automatically", file=sys.stderr)
        return
    if outcome.line:   # a failure's one line is the log's own stderr echo
        print(f"  {outcome.line}")


def _adopt_snapshots(paths: BoxPaths, replaced: str, header: str) -> None:
    """Sign the snapshots the replaced release took unsigned (backup_adopt),
    so restore and the first rollback still find them trusted. Never fails
    the upgrade nor keeps the timers from starting, whatever goes wrong:
    each problem is printed, logged, and recorded for root's check-all."""
    print(header)
    try:
        for text, warning in adopt_at_upgrade(paths, replaced):
            print(f"  WARNING: {text}" if warning else f"  {text}",
                  file=sys.stderr if warning else sys.stdout)
    except Exception as e:  # noqa: BLE001 -- adoption must never roll back an upgrade
        log_error("backup-adopt", f"upgrade could not adopt the existing snapshots: {e!r}",
                  paths)
        print(f"  WARNING: adopting the existing backup snapshots failed "
              f"({type(e).__name__}: {e}); the upgrade goes on. Snapshots without a "
              f"signature file need --allow-unsigned to restore", file=sys.stderr)


def _apply_log_bounds(paths: BoxPaths, step: int, total: int) -> None:
    """logging.max_age as this release bounds it, now rather than at the
    next daily run. A source it cannot bound is reported here, in the log
    and by the retention-bounds health check; it never fails the upgrade
    nor keeps the timers from starting, whatever goes wrong in it."""
    print(f"[{step}/{total}] Applying log retention bounds...")
    if not running_as_root():
        print("  Skipped: only root can; the daily log-retention run (04:30) applies them")
        return
    try:
        outcome = run_log_bounds(paths)
        print_outcome(outcome, indent="  ")
    except Exception as e:   # noqa: BLE001 -- a retention failure must never roll back an upgrade
        log_error("log-retention", f"upgrade --apply could not apply the bounds: {e!r}", paths)
        print(f"  WARNING: applying the log retention bounds failed ({type(e).__name__}: {e}); "
              f"the upgrade goes on. The daily log-retention run (04:30) tries again, and "
              f"health's retention-bounds row shows what it finds",
              file=sys.stderr)
        return
    if not outcome.ok:
        print("  WARNING: the log retention bounds are not all in place (see above). The daily "
              "boxmunge-log-retention run tries again, except a change that made its service "
              "fail, which it retries a week later; health's retention-bounds row shows "
              "what is still missing", file=sys.stderr)


def _report_busy(paths: BoxPaths, excluded: Exclusions, restart: Restart) -> None:
    """Last in the apply's output, where it is read: the projects another
    operation held, which this release has not fully reached. Those not
    regenerated at all are named with their fix and the pending record."""
    busy = sorted(set(excluded.busy) | set(restart.skipped_locked))
    if busy:
        stale = (f" Not regenerated (overlay still an older release's): "
                 f"{pending_text(paths, excluded)}" if excluded.busy else "")
        sys.stdout.flush()  # journald interleaves the two streams: this line must be last
        print(f"\nWARNING: {len(busy)} project(s) were busy with another operation and were "
              f"not fully upgraded: {', '.join(busy)}. Each picks up this release at its next "
              f"deploy, resume or recover; redeploy it once that operation ends.{stale}",
              file=sys.stderr, flush=True)


def _run_apply(paths: BoxPaths, current_version: str, new_version: str) -> int:
    """Run migrate/regen/reload/restart/version-write, adopt the snapshots
    taken before signing and apply the log bounds (each never a failure, and
    neither keeps the other from running), then start the timers.

    The upgrade shim handles stash creation, health checks, and rollback
    externally, so we skip those here. Returns 0 on success and 1 if any
    step failed, which makes the shim roll back. The timers start last, once
    every project lock the apply took is released.
    """
    print("boxmunge upgrade --apply")
    print("========================\n")
    print(f"  Current: {current_version}")
    print(f"  New:     {new_version}\n")
    try:
        from boxmunge.access.migration import upgrade_access
        upgrade_access(paths)
        migrated, regen, excluded = _migrate_regenerate_reload(paths, 1, 6)
    except (ManifestError, MigrationError, UpgradeGateError, ConfigError) as e:
        return _gate_failed(paths, e)
    restart = _restart(paths, 3, 6, regen.refused, excluded)
    rc = _finish(paths, f"Apply {current_version} -> {new_version}",
                 migrated, regen, excluded, restart, new_version)
    if rc == 0:
        _adopt_snapshots(paths, current_version, "[4/6] Adopting the backup snapshots taken "
                                                 "before signing...")
        _apply_log_bounds(paths, 5, 6)
        rc = _start_timers(paths, 6, 6)
    _report_busy(paths, excluded, restart)
    return rc


def _run_full(
    paths: BoxPaths,
    current_version: str,
    new_version: str,
    skip_self_test: bool,
) -> int:
    """Run the complete five-step upgrade flow."""
    print("[1/5] Creating stash...")
    try:
        print(f"  Stash: {create_stash(paths).path.name}")
    except Exception as e:
        print(f"  ERROR: Stash failed: {e}", file=sys.stderr)
        log_error("upgrade", f"Stash failed: {e}", paths)
        return 1

    try:
        from boxmunge.access.migration import upgrade_access
        upgrade_access(paths)
        migrated, regen, excluded = _migrate_regenerate_reload(paths, 2, 5)
    except (ManifestError, MigrationError, UpgradeGateError, ConfigError) as e:
        return _gate_failed(paths, e)
    restart = _restart(paths, 4, 5, regen.refused, excluded)
    from boxmunge.plugin_report import republish_after_upgrade
    republish_after_upgrade(paths)
    from boxmunge.identity.auth_sites import sync_after_upgrade
    sync_after_upgrade(paths)
    prune_stashes(paths, keep=5)

    print("\n[5/5] Post-upgrade validation")
    if skip_self_test:
        print("  Self-test skipped.")
    elif _signer_unusable(paths):
        pass   # said why: a signing problem never fails an upgrade
    else:
        print("\nRunning self-test...")
        if run_self_test(paths, trigger=UPGRADE) != 0:
            return _gate_failed(paths, UpgradeGateError("self-test failed"))

    print("\nRunning health check...")
    if run_health(paths) == 2:
        return _gate_failed(paths, UpgradeGateError("health check found critical issues"))

    rc = _finish(paths, f"Upgrade {current_version} -> {new_version}",
                 migrated, regen, excluded, restart, new_version)
    if rc == 0:
        _adopt_snapshots(paths, current_version, "\nAdopting the backup snapshots taken "
                                                 "before signing...")
        print(f"\nUpgrade complete: {current_version} -> {new_version}")
    return rc


def _signer_unusable(paths: BoxPaths) -> bool:
    """Whether the backup signer cannot sign: then the self-test, whose
    canary backup and restore need it, is skipped with a warning instead of
    failing the upgrade. Backups fail and alert until it is fixed."""
    try:
        signer_client.check(paths)
    except SignerError as e:
        message = (f"Self-test skipped: its canary backup needs the backup signer, which "
                   f"cannot sign ({e.cause}). Fix: {e.fix}. Then run `{cmd_hint('self-test')}`. "
                   f"The upgrade goes on; backups fail, and alert, until the signer is fixed.")
        print(f"  WARN: {message}", file=sys.stderr)
        log_warning("upgrade", message, paths)
        return True
    return False


def run_upgrade(
    paths: BoxPaths,
    skip_self_test: bool = False,
    *,
    dry_run: bool = False,
    apply_only: bool = False,
) -> int:
    """Dispatch upgrade to the appropriate mode. Returns 0 on success."""
    if dry_run:
        return _run_dry(paths)

    print("boxmunge upgrade")
    print("================\n")

    current_version = read_installed_version(paths)
    new_version = get_build_version()
    print(f"  Current: {current_version}")
    print(f"  New:     {new_version}\n")

    if apply_only:
        return _run_apply(paths, current_version, new_version)

    return _run_full(paths, current_version, new_version, skip_self_test)


UPGRADE_USAGE = """\
Usage: boxmunge upgrade [--dry-run | --apply] [--skip-self-test]

Manual upgrade entry point. From the deploy shell, `upgrade` (no args) and
`upgrade --target VERSION` are routed through the root-context bash shim,
which handles stash + venv swap + probation; as root, run
`boxmunge-upgrade target VERSION` instead. `upgrade --repair-deps` (deploy
shell; as root `boxmunge-upgrade repair-deps`) installs the installed
release's hash-pinned dependencies into the live environment, also during
probation. The flags below are for the shim and direct invocations only.

Flags:
  --dry-run         Render manifest migrations and configs in memory and
                    report; writes nothing. The shim's pre-flight check.
  --apply           Migrate/regen/reload/restart only. The shim calls this
                    after creating its own stash; do not use directly.
  --skip-self-test  Skip the self-test, which only a direct run without
                    --apply makes; an upgrade through the shim runs none.
  -h, --help        Show this message.
"""


def cmd_upgrade(args: list[str]) -> None:
    """CLI entry point for upgrade command."""
    if "-h" in args or "--help" in args:
        print(UPGRADE_USAGE)
        sys.exit(0)

    known = {"--skip-self-test", "--dry-run", "--apply"}
    unknown = [a for a in args if a not in known]
    if unknown:
        print(f"ERROR: unknown argument(s): {' '.join(unknown)}", file=sys.stderr)
        print(UPGRADE_USAGE, file=sys.stderr)
        sys.exit(2)

    skip_self_test = "--skip-self-test" in args
    dry_run = "--dry-run" in args
    apply_only = "--apply" in args
    if dry_run and apply_only:
        print("ERROR: --dry-run and --apply are mutually exclusive", file=sys.stderr)
        sys.exit(2)

    paths = BoxPaths()
    sys.exit(run_upgrade(paths, skip_self_test, dry_run=dry_run, apply_only=apply_only))
