# SPDX-License-Identifier: Apache-2.0
"""boxmunge health -- non-destructive platform health audit.

Checks system configuration, component health, config drift, and
recent log patterns. No writes, no restarts.

Exit 2 during an upgrade's probation rolls the platform back and blocklists
the release, and a traceback exits 1, which reads as healthy. So an error is
either a platform component a probe saw broken, or a defect in this
release's own code (a check module that cannot be imported, a missing
name): rolling back is the fix for both. A probe that timed out or could
not tell, any per-project input, and any other exception a check raises
warn. Each check runs under run_guarded, so none can take the report down.
"""

import importlib
import json
import os
import subprocess
import sys
import time
import types
from collections.abc import Callable
from dataclasses import dataclass, field

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.docker_run import docker_env
from boxmunge.paths import BoxPaths


@dataclass
class HealthCheck:
    name: str
    # "ok" | "warn" | "error" | "skip". "skip" means the check could not be
    # performed (e.g. it needs root and health was run as a non-root user);
    # it is informational and never affects the exit code.
    status: str
    detail: str


@dataclass
class HealthReport:
    checks: list[HealthCheck] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        if any(c.status == "error" for c in self.checks):
            return 2
        if any(c.status == "warn" for c in self.checks):
            return 1
        return 0

    def format_text(self) -> str:
        lines = ["boxmunge health report:", ""]
        for check in self.checks:
            icon = {
                "ok": "OK", "warn": "WARN", "error": "ERR", "skip": "SKIP",
            }[check.status]
            line = f"  {icon:4s} {check.name}"
            if check.detail:
                line += f" -- {check.detail}"
            lines.append(line)
        lines.append("")
        if self.exit_code == 0:
            lines.append("RESULT: HEALTHY")
        elif self.exit_code == 1:
            lines.append("RESULT: WARNINGS")
        else:
            lines.append("RESULT: ISSUES FOUND")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "healthy": self.exit_code == 0,
            "exit_code": self.exit_code,
            "checks": [
                {"name": c.name, "status": c.status, "detail": c.detail}
                for c in self.checks
            ],
        }

    def format_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


def check_docker_running() -> HealthCheck:
    """Check if Docker daemon is running."""
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True, text=True, check=False, timeout=10,
            env=docker_env(),
        )
        if result.returncode == 0:
            return HealthCheck("docker", "ok", "Docker daemon running")
        return HealthCheck("docker", "error", "Docker daemon not responding")
    except FileNotFoundError:
        return HealthCheck("docker", "error", "docker CLI not found")
    # A timeout says the daemon is busy, not that it is down: run_guarded warns.


# container-update recreating boxmunge-caddy (or an upgrade, boxmunge-system)
# leaves it missing or stopped for a few seconds. A container check that
# finds an error probes once more after this long, and errors only if the
# second probe agrees: a probation run landing in that window must not roll
# back. Two such re-probes add at most 10 s to the shim's 60 s/180 s budget.
REPROBE_DELAY = 5.0


def _confirmed(probe: Callable[[], HealthCheck]) -> HealthCheck:
    """*probe*'s result; an error only if a second probe REPROBE_DELAY later agrees."""
    first = probe()
    if first.status != "error":
        return first
    time.sleep(REPROBE_DELAY)
    return probe()


def check_caddy_container() -> HealthCheck:
    """Check that the platform's Caddy container is running and healthy.

    Error when it is missing, not running or restarting on two probes
    REPROBE_DELAY apart (_confirmed): no site is served.
    Warn when it runs but is starting or unhealthy, or `docker inspect`
    fails for another reason (container-update recreating it, a busy
    daemon): neither shows Caddy down.

    The host's CrowdSec follows boxmunge-caddy by name, so a container of
    that name from any compose project but the platform's own `caddy`
    (caddy/compose.yml) is an error: CrowdSec would read its output as
    Caddy's. Compose sets the project label itself; a service cannot."""
    return _confirmed(_probe_caddy)


def _probe_caddy() -> HealthCheck:
    fmt = ("{{.State.Running}}|{{.State.Restarting}}|"
           "{{if .State.Health}}{{.State.Health.Status}}{{end}}|"
           f'{{{{index .Config.Labels "{COMPOSE_PROJECT_LABEL}"}}}}')
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", fmt, "boxmunge-caddy"],
            capture_output=True, text=True, check=False, timeout=10,
            env=docker_env(),
        )
    except FileNotFoundError:
        return HealthCheck("caddy", "error", "docker CLI not found, so Caddy cannot be checked")
    if result.returncode != 0:
        if "No such object" in result.stderr or "No such container" in result.stderr:
            return HealthCheck("caddy", "error", "Caddy container not found")
        return HealthCheck("caddy", "warn", f"`docker inspect boxmunge-caddy` failed "
                           f"({result.stderr.strip() or result.returncode}); run `health` again")
    running, restarting, health, project = (result.stdout.strip().split("|") + [""] * 4)[:4]
    if project != "caddy":
        return HealthCheck(
            "caddy", "error",
            f"boxmunge-caddy belongs to compose project {project!r}, not the "
            f"platform's caddy: CrowdSec reads its output as Caddy's. Remove it "
            f"and run: docker compose -f /opt/boxmunge/caddy/compose.yml "
            f"-f /opt/boxmunge/caddy/compose.override.yml up -d")
    if restarting == "true":
        return HealthCheck("caddy", "error", "Caddy container is restarting (it keeps exiting); "
                           "`docker logs boxmunge-caddy` shows why")
    if running != "true":
        return HealthCheck("caddy", "error", "Caddy container is not running; "
                           "`docker logs boxmunge-caddy` shows why")
    if health == "healthy":
        return HealthCheck("caddy", "ok", "Caddy container healthy")
    return HealthCheck("caddy", "warn", f"Caddy container status: {health or 'no healthcheck'}")


def check_system_container(paths: BoxPaths) -> HealthCheck:
    """Check boxmunge-system is running with this root's mounts, on an image
    built from the installed definition.

    An error when it is not usable on two probes REPROBE_DELAY apart
    (_confirmed): age and rclone have no host fallback, so backups, restores
    and backup-sync all fail while it fails. A warning when
    it runs a previous image (a rebuild failed): backups still work, and an
    error would roll back a platform upgrade in probation.
    """
    return _confirmed(lambda: _probe_system_container(paths))


def _probe_system_container(paths: BoxPaths) -> HealthCheck:
    from boxmunge.system_container import (
        SystemContainerError, SystemContainerTimeout, connect, stale_image,
    )
    try:
        connect(paths)
        stale = stale_image(paths)
    except SystemContainerTimeout as e:  # Docker is busy: it says nothing about the container
        return HealthCheck("system-container", "warn", str(e))
    except SystemContainerError as e:
        return HealthCheck("system-container", "error", str(e))
    if stale:
        return HealthCheck("system-container", "warn", stale)
    return HealthCheck("system-container", "ok", "boxmunge-system running")


def check_file_permissions(paths: BoxPaths) -> HealthCheck:
    """Check critical file permissions."""
    issues = []
    if paths.backup_key.exists():
        mode = paths.backup_key.stat().st_mode & 0o777
        if mode not in (0o600, 0o640):
            issues.append(
                f"backup.key mode {oct(mode)} (expected 0600/0640)"
            )
    if paths.host_secrets.exists():
        mode = paths.host_secrets.stat().st_mode & 0o777
        if mode != 0o600:
            issues.append(
                f"host secrets.env mode {oct(mode)} (expected 0600)"
            )
    if issues:
        return HealthCheck("permissions", "warn", "; ".join(issues))
    return HealthCheck("permissions", "ok", "Critical file permissions correct")


def check_age_key(paths: BoxPaths) -> HealthCheck:
    """Check if the age backup key is valid."""
    if not paths.backup_key.exists():
        return HealthCheck("age-key", "error", "Backup key not found")
    try:
        content = paths.backup_key.read_text()
    except (OSError, UnicodeDecodeError) as e:
        if isinstance(e, PermissionError) and os.geteuid() != 0:
            raise  # run_guarded: needs root
        return HealthCheck("age-key", "error", f"cannot read the backup key: {e}")
    if "AGE-SECRET-KEY-" not in content:
        return HealthCheck(
            "age-key", "error",
            "Backup key does not contain an age identity",
        )
    return HealthCheck("age-key", "ok", "Backup key valid")


def check_recent_errors(paths: BoxPaths) -> HealthCheck:
    """Scan operational log for recent errors."""
    from boxmunge.commands.log_cmd import query_log

    read = query_log(paths, level="error", since="24h")
    errors = read.entries

    if read.torn:
        return HealthCheck(
            "recent-errors", "warn",
            f"{len(errors)} error(s) in last 24h, and {len(read.torn)} torn "
            f"line(s) in the operational log that may have been errors (first: "
            f"{read.torn[0]}); `log --since 24h` lists them",
        )
    if len(errors) > 10:
        return HealthCheck(
            "recent-errors", "warn",
            f"{len(errors)} errors in last 24h",
        )
    if errors:
        return HealthCheck(
            "recent-errors", "ok",
            f"{len(errors)} error(s) in last 24h (within threshold)",
        )
    return HealthCheck("recent-errors", "ok", "No errors in last 24h")


def timeout_detail(e: subprocess.TimeoutExpired) -> str:
    """A timed-out probe's warning, naming the command."""
    cmd = " ".join(map(str, e.cmd)) if isinstance(e.cmd, (list, tuple)) else str(e.cmd)
    return (f"`{cmd}` did not answer within {e.timeout:g}s, so this could not be checked "
            f"(a busy host does this); run `health` again, and `doctor` if it repeats")


def _code_defect(e: Exception) -> str | None:
    """What is broken, when *e* means this release's own code is: a module
    that cannot be imported, a missing name or module attribute, a syntax
    error. None for anything a check's input or the host can cause."""
    if isinstance(e, ImportError):
        return f"cannot import {e.name or 'a module'}"
    if isinstance(e, SyntaxError):
        return f"syntax error in {e.filename}:{e.lineno}"
    if isinstance(e, NameError):
        return f"name {e.name!r} is not defined"
    obj = getattr(e, "obj", None)
    if isinstance(e, AttributeError) and isinstance(obj, types.ModuleType):
        return f"module {obj.__name__} has no attribute {e.name!r}"
    return None


def run_guarded(name: str, check: Callable[[], HealthCheck], paths: BoxPaths, *,
                log: bool = True) -> HealthCheck:
    """Run one check so that nothing it raises takes the report down.

    A timed-out probe warns, naming the command. A PermissionError from a
    non-root caller (the deploy shell) is a SKIP: root's health timer runs the
    check and collect_health shows its record (root_health). A defect in
    boxmunge's own code (_code_defect) is an error, so an upgrade's probation
    rolls the release back. Anything else warns with the exception. Both are
    logged, unless `log` is False (root's five-minute tick, whose record
    carries the message instead of a log entry every five minutes).
    """
    try:
        return check()
    except subprocess.TimeoutExpired as e:
        return HealthCheck(name, "warn", timeout_detail(e))
    except Exception as e:  # noqa: BLE001 -- reported below, never swallowed
        if isinstance(e, PermissionError) and os.geteuid() != 0:
            return HealthCheck(name, "skip", f"needs root ({e}); root's health timer checks it")
        from boxmunge.log import log_error
        defect = _code_defect(e)
        message = (f"the {name} check cannot run: this boxmunge release is broken "
                   f"({defect}; {type(e).__name__}: {e})" if defect else
                   f"the {name} check failed unexpectedly ({type(e).__name__}: {e})")
        if log:
            log_error("health", message, paths)
        if defect:
            return HealthCheck(name, "error", f"{message}; reinstall or roll back the release")
        return HealthCheck(name, "warn", f"{message}; run `health` again, and report it "
                           f"with this line if it repeats")


def _ssh_port(paths: BoxPaths) -> int:
    from boxmunge.config import ConfigError, load_config
    from boxmunge.log import log_warning
    try:
        return load_config(paths).get("ssh_port", 922)
    except ConfigError as e:
        log_warning("health", f"could not load config, defaulting ssh_port=922: {e}", paths)
        return 922


def _http3(paths: BoxPaths) -> bool:
    """Whether Caddy publishes 443/udp (http3.enabled); UFW then needs the rule."""
    from boxmunge.config import ConfigError, load_config
    try:
        return load_config(paths)["http3"]["enabled"]
    except ConfigError:
        return True


# String-based on purpose, not a direct CHECKS tuple: probation reads the whole report, so one
# unimportable module fails only its row (test_an_unimportable_module_fails_its_check_with_exit_2).
def _in(module: str, func: str, *args, **kwargs) -> Callable[[], HealthCheck]:
    """boxmunge.health_checks.<module>.<func>(*args, **kwargs), imported when
    the check runs, so a module that cannot be imported fails only its check."""
    def check() -> HealthCheck:
        mod = importlib.import_module(f"boxmunge.health_checks.{module}")
        return getattr(mod, func)(*args, **kwargs)
    return check


def _alert_channel_checks(paths: BoxPaths) -> list[tuple[str, Callable[[], HealthCheck]]]:
    """One `alert-channel-<name>` row per alert channel. Enumerating them
    reads the config here, not in a row, so a module that cannot be
    imported costs only these rows: the `alerts` row, which imports the
    same module, fails with the reason (and an unreadable config is
    reported there too)."""
    try:
        mod = importlib.import_module("boxmunge.health_checks.alerts")
    except Exception:  # noqa: BLE001 -- reported by the `alerts` row
        return []
    return mod.channel_checks(paths)


def _checks(paths: BoxPaths) -> list[tuple[str, Callable[[], HealthCheck]]]:
    """(name, check) for every health check, in report order."""
    return [
        ("docker", check_docker_running),
        ("caddy", check_caddy_container),
        ("gate", _in("gate", "check_gate", paths)),
        ("ui-walls", _in("walls", "check_walls", paths)),
        ("identity", _in("identity", "check_identity", paths)),
        ("system-container", lambda: check_system_container(paths)),
        ("permissions", lambda: check_file_permissions(paths)),
        ("age-key", lambda: check_age_key(paths)),
        ("project-containers", _in("projects", "check_project_containers", paths)),
        ("certificates", _in("certificates", "check_certificates", paths)),
        ("lifecycle", _in("projects", "check_lifecycle_blocked", paths)),
        ("self-test", _in("self_test", "check_self_test", paths)),
        ("config-drift", _in("projects", "check_config_drift", paths)),
        ("overlay-regen", _in("overlay_regen", "check_overlay_regen", paths)),
        ("recent-errors", lambda: check_recent_errors(paths)),
        ("operational-log", _in("operational_log", "check_operational_log", paths)),
        ("audit-log", _in("audit_log", "check_audit_log", paths)),
        ("jobs-runner", _in("jobs_runner", "check_jobs_runner", paths)),
        ("app-admin", _in("app_admin", "check_app_admin", paths)),
        ("plugin-runner", _in("plugin_runner", "check_plugin_runner", paths)),
        ("plugin-scan", _in("plugin_scan", "check_plugin_scan", paths)),
        ("dashboard-version", _in("dashboard_version", "check_dashboard_version", paths)),
        ("dashboard-claim", _in("dashboard_claim", "check_dashboard_claim", paths)),
        ("alerts", _in("alerts", "check_alerts", paths)),
        *_alert_channel_checks(paths),
        ("appearance", _in("appearance", "check_appearance", paths)),
        ("host-config", _in("host_config", "check_host_config", paths)),
        ("backup-freshness", _in("backup_freshness", "check_backup_freshness", paths)),
        ("offsite-backup", _in("offsite_backup", "check_offsite_backup", paths)),
        ("offsite-retention", _in("offsite_retention", "check_offsite_retention", paths)),
        ("recovery-rehearsal", _in("recovery", "check_recovery", paths)),
        ("retention-bounds", _in("retention_bounds", "check_retention_bounds", paths)),
        ("retention-holds", _in("retention_holds", "check_retention_holds", paths)),
        ("container-updates", _in("container_updates", "check_container_updates", paths)),
        ("platform-updates", _in("platform_updates", "check_platform_updates", paths)),
        ("upgrade-probation", _in("upgrade_probation", "check_upgrade_probation", paths)),
        ("upgrade-slot", _in("upgrade_slot", "check_upgrade_slot", paths)),
        ("platform-files", _in("platform_files", "check_platform_files", paths)),
        ("backup-signing", _in("backup_signing", "check_backup_signing", paths)),
        ("docker-userns", _in("userns", "check_docker_userns", paths)),
        ("sshd-hardening", _in("sshd", "check_sshd_hardening")),
        ("sshd-deploy-env", _in("sshd", "check_sshd_deploy_env")),
        ("deploy-keys", _in("deploy_keys", "check_deploy_keys", paths)),
        ("security-profiles", _in("security", "check_security_profiles", paths)),
        ("cve-scan", _in("security", "check_cve_scan_freshness", paths)),
        ("kev-watch", _in("security", "check_kev_watch_freshness", paths)),
        ("cve-hardening", _in("security", "check_cve_hardening_upcoming", paths)),
        ("autofix-queue", _in("autofix", "check_autofix_queue", paths)),
        ("service-users", _in("service_users", "check_service_users", paths)),
        ("registry", _in("registry", "check_registry_drift", paths)),
        ("plugin-storage", _in("plugin_storage", "check_plugin_storage", paths)),
        ("plugin-access", _in("plugin_access", "check_plugin_access", paths)),
        ("reserved-hosts", _in("reserved_hosts", "check_reserved_hosts", paths)),
        ("ui-sites", _in("ui_sites", "check_ui_sites", paths)),
        ("cdn-trust", _in("cdn_trust", "check_cdn_trust", paths)),
        ("caddy-ingress", _in("caddy_ingress", "check_caddy_ingress", paths)),
        ("ipv6-edge", _in("ipv6_edge", "check_ipv6_edge", paths)),
        ("ufw", lambda: _in("hardening", "check_ufw", ssh_port=_ssh_port(paths), http3=_http3(paths))()),
        ("crowdsec", _in("hardening", "check_crowdsec")),
        ("crowdsec-bouncer", _in("host_defences", "check_crowdsec_bouncer")),
        ("crowdsec-firewall", _in("host_defences", "check_crowdsec_firewall")),
        ("crowdsec-sshd", _in("host_defences", "check_crowdsec_sshd")),
        ("crowdsec-online", _in("crowdsec_online", "check_crowdsec_online", paths)),
        ("fail2ban", _in("host_defences", "check_fail2ban")),
        ("trusted-addresses", _in("trusted_addresses", "check_trusted_addresses", paths)),
        ("disk-space", _in("disk_space", "check_disk_space", paths)),
        ("swap", _in("host_defences", "check_swap", paths)),
        ("build-userns", _in("build_worker", "check_build_userns")),
        ("build-account", _in("build_worker", "check_build_account", paths)),
        ("aide", _in("hardening", "check_aide_status", paths)),
        ("auditd", _in("hardening", "check_auditd")),
        ("auto-updates", _in("os_updates", "check_os_updates")),
        ("docker-patching", _in("docker_patching", "check_docker_patching", paths)),
        ("sysctl", _in("hardening", "check_sysctl_hardening")),
        ("timers", _in("hardening", "check_systemd_timers")),
    ]


def collect_health(paths: BoxPaths) -> HealthReport:
    """Run every health check. `health` and the MCP health tool both use this.

    Run as anyone but root, the checks root alone can make come from root's
    health record (root_health.merge), with their age."""
    checks = [run_guarded(name, check, paths) for name, check in _checks(paths)]
    if os.geteuid() != 0:
        from boxmunge.root_health import merge
        checks = merge(checks, paths)
    return HealthReport(checks=checks)


def collect_root_checks(paths: BoxPaths) -> list[HealthCheck]:
    """Root's tick: run the checks that need root (root_health.ROOT_CHECKS)."""
    from boxmunge.root_health import ROOT_CHECKS
    return [run_guarded(name, check, paths, log=False)
            for name, check in _checks(paths) if name in ROOT_CHECKS]


# --- tiers, for apid's live-state collector (api/live_state) ----------------

# Checks that only read a few state or config files: apid's collector runs
# these every few seconds while a dashboard is open. Every other check (Docker,
# network, log and file scans, host tools) is slow and runs about once a
# minute, so a new check can never make that hot path expensive by default.
FAST_CHECKS = frozenset({
    "permissions", "age-key", "lifecycle", "self-test", "alerts", "appearance", "offsite-backup",
    "autofix-queue", "dashboard-claim", "dashboard-version", "host-config",
    "upgrade-probation", "upgrade-slot", "ui-walls", "platform-updates",
    "cve-scan", "kev-watch", "cve-hardening",
})
TIERS = ("fast", "slow")


def check_tier(name: str) -> str:
    return "fast" if name in FAST_CHECKS else "slow"


def run_tier(paths: BoxPaths, tier: str, *, log: Callable[[str], bool],
             skip_root: bool) -> list[HealthCheck]:
    """Run one tier's checks (FAST_CHECKS, or the rest), each under
    run_guarded; `log(name)` says whether that check's failure is logged.
    With `skip_root`, the root-only checks (root_health.ROOT_CHECKS) are not
    run: their results come from root's record (assemble)."""
    if tier not in TIERS:
        raise ValueError(f"unknown health tier {tier!r}")
    from boxmunge.root_health import ROOT_CHECKS
    return [run_guarded(name, check, paths, log=log(name))
            for name, check in _checks(paths)
            if check_tier(name) == tier and not (skip_root and name in ROOT_CHECKS)]


def assemble(paths: BoxPaths, checks: list[HealthCheck], *,
             merge_root: bool) -> list[tuple[HealthCheck, object]]:
    """*checks* in report order. With `merge_root`, root's record replaces
    what it should and supplies the root checks not run (root_health),
    whatever this process's uid. Each comes with root's record time (a
    datetime) when it is root's, else None."""
    sourced: list[tuple[HealthCheck, object]] = [(check, None) for check in checks]
    if merge_root:
        from boxmunge.root_health import merge_sourced
        sourced = merge_sourced(checks, paths)
    order = {name: index for index, (name, _) in enumerate(_checks(paths))}
    return sorted(sourced, key=lambda pair: order.get(pair[0].name, len(order)))


def run_health(paths: BoxPaths, *, as_json: bool = False) -> int:
    """Run all health checks and report."""
    report = collect_health(paths)
    if as_json:
        print(report.format_json())
    else:
        print(report.format_text())

    return report.exit_code


def cmd_health(args: list[str]) -> None:
    """CLI entry point for health command."""
    from boxmunge.commands.argv import parse_args
    parsed = parse_args("health", args, flags={"--json"})
    paths = BoxPaths()
    sys.exit(run_health(paths, as_json=parsed.has("--json")))
