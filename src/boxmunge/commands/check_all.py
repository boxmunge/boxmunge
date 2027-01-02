"""boxmunge check-all: the five-minute health tick over every project.

Each project is checked under its lock unless it is blocked, held or
stopped by the monitor; its one smoke run (boxmunge.commands.check) decides
the status that the health state machine records and alerts on.
"""

import functools
import sys
import traceback
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Callable, TypeVar

from boxmunge.cmd_hint import cmd_hint
from boxmunge import compose_inventory, host_config_alert
from boxmunge.commands import check
from boxmunge.commands.argv import parse_args
from boxmunge.commands.check_holds import tick_hold
from boxmunge.commands.health_state import (
    record_still_stopped, tick_sees_stop, update_health_state,
)
from boxmunge.config import ConfigError
from boxmunge.fileutil import project_lock, LockError
from boxmunge.fleet import report_project_failure
from boxmunge.fs_walk import running_as_root
from boxmunge.lifecycle import BlockReason, is_blocked
from boxmunge.pause import awaiting_deploy
from boxmunge.log import log_error, log_operation
from boxmunge.manifest import load_manifest, ManifestError
from boxmunge.paths import BoxPaths
from boxmunge.project_inventory import project_dir_names
from boxmunge.redeploy_hint import deploy_ways
from boxmunge.state import StateError, read_state, write_state

if TYPE_CHECKING:
    from boxmunge.commands.check import TickListing

T = TypeVar("T")


def run_check_all(paths: BoxPaths, *, read_only: bool) -> int:
    """Run health checks across every project.

    Default mode (mutator): writes health state, may call ``compose_down``
    on critical results, and emits Pushover notifications. This is the
    form the systemd timer drives.

    ``read_only``: run the same per-project checks and print the report,
    but skip every side effect — no state writes, no container stops,
    no notifications. The exit code still reflects the worst severity.

    A project whose check fails (an unreadable manifest or state file, or
    any other error) is reported on stderr and in the log, and the loop
    carries on with the rest. A host config that cannot be loaded, and a
    pre-pass (docker-userns, disk space, backup alerts, certificates, and as root the
    retry of backup adoptions an upgrade deferred and the root health
    record) that fails, are reported the same way. As root the tick also
    records firewall drops, what they are and the scheduled jobs' states;
    none of those fails the tick.

    Returns the worst per-project status (0 ok, 1 warning, 2 critical),
    at least 1 if any project could not be checked, and 2 if docker-userns
    reports an error (broken remapping).
    """
    worst = 0
    failed: list[str] = []
    soak_bad: list[str] = []
    if not read_only and not _host_config_usable(paths):
        worst = 1
        soak_bad.append("host configuration unusable")
    if not read_only:
        from boxmunge.backup_alerts import alert_backups
        from boxmunge.health_checks.userns import alert_docker_userns
        ran, userns = _pre_pass(paths, "the docker-userns alert",
                                lambda: alert_docker_userns(paths))
        if not ran:
            soak_bad.append("docker-userns check failed")
            worst = max(worst, 1)
        elif userns.status == "error":
            worst = 2
        # Never the userns soak's: that commit frees disk space.
        from boxmunge.health_checks.disk_space import alert_disk_space
        if not _pre_pass(paths, "the disk space alert", lambda: alert_disk_space(paths))[0]:
            worst = max(worst, 1)
        if not _pre_pass(paths, "the backup alerts", lambda: alert_backups(paths))[0]:
            worst = max(worst, 1)
            soak_bad.append("backup alerts failed")
        if not _watch_certificates(paths):
            worst = max(worst, 1)
            soak_bad.append("certificate watch failed")
        if running_as_root():
            # Root's alone: the hold records sit under upgrade-root.
            from boxmunge.health_checks.retention_holds import alert_retention_holds
            if not _pre_pass(paths, "the hold alerts", lambda: alert_retention_holds(paths))[0]:
                worst = max(worst, 1)
                soak_bad.append("hold alerts failed")
            from boxmunge.backup_adopt import retry_pending
            if not _pre_pass(paths, "the backup adoption retry",
                             lambda: retry_pending(paths))[0]:
                worst = max(worst, 1)
                soak_bad.append("backup adoption failed")
            from boxmunge.worker_heal import heal
            # Like the firewall drop record: a failure is logged, and does not fail the tick.
            from boxmunge.self_test_schedule import alert_time_limit, tick as self_test_tick
            _pre_pass(paths, "the self-test tidy-up", lambda: self_test_tick(paths))
            _pre_pass(paths, "the self-test time limit alert", lambda: alert_time_limit(paths))
            _pre_pass(paths, "the dashboard worker heal", lambda: heal(paths))
            from boxmunge.recovery.schedule import tick as tidy_rehearsals
            _pre_pass(paths, "the rehearsal tidy-up", lambda: tidy_rehearsals(paths))
            from boxmunge.app_admin_heal import heal as heal_app_admin
            from boxmunge.caddy_ingress_heal import heal as heal_ingress
            from boxmunge.gate_socket_heal import heal as heal_gate_socket
            _pre_pass(paths, "the app admin heal", lambda: heal_app_admin(paths))
            _pre_pass(paths, "the gate socket heal", lambda: heal_gate_socket(paths))
            _pre_pass(paths, "the Caddy ingress heal", lambda: heal_ingress(paths))
            from boxmunge.access import approving
            _pre_pass(paths, "the access approval tidy-up", lambda: approving.tick(paths))
            from boxmunge.identity import idp_heal
            _pre_pass(paths, "the identity service heal", lambda: idp_heal.heal(paths))
    projects_dir = paths.projects
    if not projects_dir.exists():
        print("No projects directory.")
        return _finish_tick(paths, read_only, worst, soak_bad)

    projects = project_dir_names(paths)

    if not projects:
        print("No projects to check.")
        return _finish_tick(paths, read_only, worst, soak_bad)

    # One `docker ps` answers every project's "which containers run each
    # service", taken at the first smoke that needs it. A failed listing is
    # not cached: the next project asks again and reports its own failure.
    tick = functools.cache(compose_inventory.running_inventory)
    for name in projects:
        try:
            result = _check_project(name, paths, read_only, tick)
            worst = max(worst, result)
            if result >= 2:  # finish_tick also checks services that must stay running
                soak_bad.append(f"{name}: status {result}")
        except Exception as e:  # noqa: BLE001 -- reported, never swallowed: the fleet goes on
            report_project_failure("check-all", name, e, paths)
            failed.append(name)
            soak_bad.append(f"{name}: check failed")

    if failed:
        print(
            f"ERROR: check-all: {len(failed)} project(s) could not be "
            f"checked: {', '.join(failed)}",
            file=sys.stderr,
        )
        worst = max(worst, 1)
    return _finish_tick(paths, read_only, worst, soak_bad)


def _finish_tick(paths, read_only, worst, soak_bad):
    if not read_only and running_as_root():
        _record_firewall_drops(paths)
        _record_firewall_detail(paths)
        _record_scheduled_jobs(paths)
        # After the projects: a slow image pull never delays their checks.
        _update_dashboard(paths)
        # Also after them: starting the gate can take minutes (a build), so it never delays a project's check.
        from boxmunge.gate_heal import heal as heal_gate
        _pre_pass(paths, "the gate heal", lambda: heal_gate(paths))
        # An unclaimed dashboard switches itself off at its deadline (ui_claim).
        from boxmunge.ui_claim import expire
        if not _pre_pass(paths, "the dashboard claim window", lambda: expire(paths))[0]:
            worst = max(worst, 1)
        from boxmunge.userns.soak_ledger import finish_tick
        if not _pre_pass(paths, "the userns soak record", lambda: finish_tick(paths, int(bool(soak_bad)), soak_bad))[0]:
            worst = max(worst, 1)
        # After the heals and the project checks, so it sees what they did and delays neither. Its
        # failures are logged once a day, like the heals', and do not fail the tick.
        from boxmunge.identity.signin_alert import tick as signin_tick
        _pre_pass(paths, "the sign-in alert", lambda: signin_tick(paths))
        # Last, so root's record shows this tick's outcome (a dashboard that
        # just updated, a claim that just expired), not the one before. Every
        # step above runs under _pre_pass and cannot stop it being written.
        if not _write_root_health(paths):
            worst = max(worst, 1)
    return worst


def _pre_pass(paths: BoxPaths, what: str, run: Callable[[], T]) -> tuple[bool, T | None]:
    """Run one of the checks that come before the project loop: (True, its
    result). A check that fails is reported loudly and gives (False, None),
    which fails the tick (exit 1); the projects are still checked."""
    try:
        return True, run()
    except Exception as e:  # noqa: BLE001 -- reported below, never swallowed
        cause = f"{what} failed: {type(e).__name__}: {e}"
        print(f"ERROR: check-all: {cause}", file=sys.stderr)
        if _first_today(paths, cause):
            log_error("check-all", cause, paths,
                      detail={"traceback": "".join(traceback.format_exception(e))})
        return False, None


def _first_today(paths: BoxPaths, cause: str) -> bool:
    """Whether `cause` is not yet logged in the last day, so a pre-pass that
    stays broken writes one log entry a day, not one every tick. A record
    that cannot be read or written costs a repeated entry, never the tick."""
    path = paths.state / "check-all-failures.json"
    now = datetime.now(timezone.utc)
    try:
        seen = read_state(path)
        last = seen.get(cause)
        if isinstance(last, str) and now - datetime.fromisoformat(last) < timedelta(days=1):
            return False
        seen[cause] = now.isoformat()
        write_state(path, {k: v for k, v in seen.items() if k == cause or _recent(v, now)})
    except (StateError, ValueError, TypeError, OSError):
        pass   # the stderr line above still says it
    return True


def _recent(stamp: object, now: datetime) -> bool:
    try:
        return now - datetime.fromisoformat(stamp) < timedelta(days=1)   # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False


def _write_root_health(paths: BoxPaths) -> bool:
    """Root's health record (root_health): the checks only root can make,
    for deploy's `health` and `doctor`. One that cannot be written fails the
    tick, and deploy's `health` says its record is stale; it never holds
    back the userns soak."""
    from boxmunge.commands.health_cmd import collect_root_checks
    from boxmunge.root_health import write_record
    return _pre_pass(paths, "the root health record",
                     lambda: write_record(paths, collect_root_checks(paths)))[0]


def _record_firewall_drops(paths: BoxPaths) -> None:
    """Root's record of firewall drops (firewall_drops.record), for the
    dashboard's shield: nft's counters need root. Its failures are logged
    once a day and never fail the tick: the shield says the record is
    stale or missing."""
    from boxmunge.firewall_drops.record import tick as firewall_tick
    _pre_pass(paths, "the firewall drop record", lambda: firewall_tick(paths))


def _record_firewall_detail(paths: BoxPaths) -> None:
    """Root's record of what the firewall drops (firewall_drops.detail):
    blocked ports from the kernel log, CrowdSec's bans by kind. As the drop
    record, its failures are logged once a day and never fail the tick."""
    from boxmunge.firewall_drops.detail import tick as detail_tick
    _pre_pass(paths, "the firewall detail record", lambda: detail_tick(paths))


def _record_scheduled_jobs(paths: BoxPaths) -> None:
    """Root's record of the scheduled jobs' states (scheduled_jobs.record),
    for the dashboard's Running now. As the drop record, its failures are
    logged once a day and never fail the tick."""
    from boxmunge.scheduled_jobs.record import tick as jobs_tick
    _pre_pass(paths, "the scheduled jobs record", lambda: jobs_tick(paths))


def _update_dashboard(paths: BoxPaths) -> None:
    """Root's retry of the dashboard's update to the running release
    (starter_update.tick). Its failures are its own: recorded, logged and
    shown by the dashboard-version health check, never this tick's, so a
    dashboard that cannot update does not hold back the userns soak."""
    from boxmunge.starter_update import tick as dashboard_tick
    _pre_pass(paths, "the dashboard update", lambda: dashboard_tick(paths))


def _watch_certificates(paths: BoxPaths) -> bool:
    """The certificate watch (cert_watch). One that fails is reported
    loudly and fails the tick (exit 1); the projects are still checked."""
    from boxmunge.cert_watch import watch_certificates
    try:
        watch_certificates(paths)
    except Exception as e:  # noqa: BLE001 -- reported below, never swallowed
        print(f"ERROR: check-all: the certificate watch failed: {type(e).__name__}: {e}",
              file=sys.stderr)
        log_error("check-all", f"the certificate watch failed: {type(e).__name__}: {e}",
                  paths)
        return False
    return True


def _host_config_usable(paths: BoxPaths) -> bool:
    """Report a host config that cannot be loaded loudly: no alert can be
    sent without it. One that loads with a wrong setting is the operator's
    to correct, not this tick's failure: host_config_alert tells them once,
    and the `host-config` health check keeps saying so."""
    try:
        host_config_alert.report(paths, "check-all")
    except ConfigError as e:
        print(f"ERROR: check-all: alerts cannot be sent: {e}", file=sys.stderr)
        log_error("check-all", f"alerts cannot be sent: {e}", paths)
        return False
    return True


def _check_project(name: str, paths: BoxPaths, read_only: bool,
                   tick: "TickListing | None" = None) -> int:
    """Check one project unless it is blocked or locked. Returns its status."""
    # Maintenance window: a deploy/stage/promote/restore in progress
    # holds the project lock. Stage transiently stops the prod container
    # to snapshot its data; a smoke run racing that transient state
    # escalates to CRITICAL and calls compose_down, leaving production
    # OFFLINE until the next promote. Hold the lock for the whole check
    # so we either skip (op in progress) or run with no lifecycle op
    # able to start underneath us — never act on a transient state.
    try:
        with project_lock(name, paths):
            return _check_one(name, paths, read_only, tick)
    except LockError:
        log_operation(
            "check-all",
            "skipped — lifecycle operation in progress (lock held)",
            paths, project=name,
        )
        return 0


def _check_one(name: str, paths: BoxPaths, read_only: bool,
               tick: "TickListing | None" = None) -> int:
    """Run a single project's check (caller holds the project lock).

    An unreadable manifest is fed to the health state machine as a
    warning carrying the cause (so the normal threshold alert fires
    instead of the project silently dropping out of monitoring), then
    re-raised for the fleet loop to report.
    """
    # A blocked (paused or CVE-quarantined) project is intentionally
    # stopped. Running smoke (which depends on a live container)
    # would fail, escalate to alerts via update_health_state, and
    # possibly call compose_down on an already-stopped project. Checked
    # under the lock, so a pause that completed while this tick waited
    # is seen. Quarantine adds a structured log entry; paused
    # historically did not (preserved).
    block = is_blocked(name, paths)
    if block:
        if block.reason is BlockReason.QUARANTINED:
            log_operation(
                "check-all", block.skip_message,
                paths, project=name,
            )
        elif awaiting_deploy(name, paths):
            print(f"{name}: PAUSED (awaiting deploy; down behind its maintenance page "
                  f"until a deploy: {deploy_ways(paths, name)})")
        return 0
    held = tick_hold(name, paths, read_only)
    if held is not None:
        return held
    # The monitor removed this project's containers after a critical
    # result. Running smoke now would only report "No such container" and
    # overwrite the real stop reason; the stop stands until recover or a
    # successful deploy (audit C-04).
    if tick_sees_stop(name, paths):
        print(f"{name}: CRITICAL (stopped by the health monitor; "
              f"run '{cmd_hint(f'recover {name}')}' or redeploy)")
        if not read_only:
            record_still_stopped(name, paths)
        return 2
    try:
        load_manifest(paths.project_manifest(name))
    except ManifestError as e:
        if not read_only:
            update_health_state(name, 1, str(e), paths)
        raise

    # One smoke run: its status decides, its message is what is recorded
    # and alerted (a second run could pass and leave the reason empty).
    result, message = check.check_with_reason(name, paths, periodic=True, tick=tick)
    if not read_only:
        update_health_state(name, result, message if result != 0 else "", paths)
    return result


def cmd_check_all(args: list[str]) -> None:
    """CLI entry point for check-all command.

    Without --read-only this is the timer-driven mutator: it writes per-
    project health state, can call compose_down on critical results, and
    emits Pushover notifications. With --read-only it only prints the
    report; no side effects. Any other argument is a usage error, so a
    mistyped --read-only can never fall through to the mutator (audit D-04).
    """
    parsed = parse_args("check-all", args, flags={"--read-only"})
    paths = BoxPaths()
    sys.exit(run_check_all(paths, read_only=parsed.has("--read-only")))
