"""boxmunge doctor — verify host health and configuration."""

import json
import os
import shutil
import subprocess
import sys

from boxmunge.config import load_config, ConfigError, version_check_enabled
from boxmunge.docker_run import docker_env
from boxmunge.paths import BoxPaths


def _root_result(paths: BoxPaths, name: str):
    """Root's result for health check `name` from root's health record, with
    its age; a WARN when the record is missing or stale."""
    from boxmunge.commands.health_cmd import HealthCheck
    from boxmunge.root_health import root_check
    found = root_check(paths, name)
    if found is None:
        return HealthCheck(name, "skip", "root's health record does not hold this check")
    return found


def run_doctor(paths: BoxPaths, as_json: bool = False) -> int:
    """Run host health checks. Returns 0 if all pass, 1 if any fail."""
    results = []

    def check(name: str, passed: bool, detail: str = "") -> None:
        status = "PASS" if passed else "FAIL"
        results.append({"name": name, "status": status, "detail": detail})

    def warn(name: str, detail: str = "") -> None:
        results.append({"name": name, "status": "WARN", "detail": detail})

    def info(name: str, detail: str = "") -> None:
        results.append({"name": name, "status": "INFO", "detail": detail})

    # Directory structure
    for subdir in ["bin", "config", "caddy/sites", "projects", "state/health",
                   "state/deploy", "templates/project", "docs", "logs"]:
        path = paths.root / subdir
        check(f"Directory {subdir}", path.is_dir(), str(path))

    # Config file
    try:
        config = load_config(paths, strict=True)
        check("Config file loads", True)
    except ConfigError as e:
        check("Config file loads", False, str(e))
        config = None

    if config:
        from boxmunge.config_values import unsigned_hook_warnings
        for warning in unsigned_hook_warnings(config.get("webhooks", []), paths.config_file):
            warn("Webhook signing", warning.message)

    def report(name: str, found) -> None:
        """A health check's result as a doctor line: ok passes, error
        fails, warn warns, skip informs."""
        if found.status in ("ok", "error"):
            check(name, found.status == "ok", found.detail)
        elif found.status == "warn":
            warn(name, found.detail)
        else:
            info(name, found.detail)

    from boxmunge.health_checks.appearance import check_appearance
    try:
        appearance = check_appearance(paths, for_doctor=True)
    except PermissionError:
        if os.geteuid() == 0:
            raise
        # Root's health record has it (root_health), as health shows it.
        report("Box appearance", _root_result(paths, "appearance"))
    else:
        if appearance.status == "warn":
            warn("Box appearance", appearance.detail)
        elif appearance.status == "error":
            check("Box appearance", False, appearance.detail)

    # deploy's sessions, an SFTP subsystem request included, all run the
    # restricted shell (ForceCommand in 00-boxmunge.conf). Asked of sshd
    # (`sshd -T`, root only), as health does: the main sshd_config's text
    # says nothing of what a drop-in read first sets. Run as deploy, root's
    # health record gives root's answer.
    from boxmunge.health_checks.sshd import check_sshd_deploy_env
    name = "deploy sessions confined to the restricted shell"
    if os.geteuid() != 0:
        report(name, _root_result(paths, "sshd-deploy-env"))
    else:
        try:
            confined = check_sshd_deploy_env()
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            warn(name, f"could not ask sshd ({type(e).__name__}: {e})")
        else:
            report(name, confined)

    from boxmunge.health_checks.deploy_keys import check_deploy_keys
    report("deploy's SSH keys",
           check_deploy_keys(paths) if os.geteuid() == 0 else _root_result(paths, "deploy-keys"))

    # The identity (sign-in) service, on a box that uses it: the list of auth
    # hosts is deploy-readable, the service's own state is root's, so as deploy
    # root's health record gives the answer.
    from boxmunge.identity import auth_host_list
    from boxmunge.state import StateError
    try:
        identity_in_use = bool(auth_host_list.read(paths))
    except StateError as e:
        identity_in_use = False
        warn("Identity sign-in service", str(e))
    if identity_in_use:
        if os.geteuid() == 0:
            from boxmunge.commands.health_cmd import run_guarded
            from boxmunge.health_checks.identity import check_identity
            report("Identity sign-in service", run_guarded("identity", lambda: check_identity(paths), paths, log=False))
        else:
            report("Identity sign-in service", _root_result(paths, "identity"))

    # MCP is part of every install; without it agents cannot operate the box.
    from boxmunge.commands.mcp_serve_cmd import MCP_REPAIR, mcp_import_error
    mcp_error = mcp_import_error()
    check("MCP package installed", mcp_error is None,
          "" if mcp_error is None else f"{mcp_error}. {MCP_REPAIR}")

    # Backup key
    key_path = paths.backup_key
    if key_path.exists():
        check("Backup key exists", True)
    else:
        warn("Backup key exists", "Not found — run init-host or generate manually")

    # Alert channels: the `pushover:` block and `alerts.channels`.
    if config:
        from boxmunge.alert_channels import channels as alert_channels
        usable, broken = alert_channels(config)
        unusable = "; ".join(f"{label}: {why}" for label, why in broken)
        if usable and not broken:
            check("Alert channels", True, ", ".join(c.name for c in usable))
        elif usable:
            warn("Alert channels", f"{', '.join(c.name for c in usable)} configured; "
                 f"not used: {unusable}")
        else:
            warn("Alert channels", "None configured — alerts won't be sent"
                 + (f" (not used: {unusable})" if unusable else ""))

    # Update discovery: the version-check opt-out costs every automatic update.
    if config and not version_check_enabled(config):
        from boxmunge.version_check_optout import OFF
        warn("Update discovery", OFF)

    # Whether anyone chose: a box that was never asked has no version_check key.
    if config:
        from boxmunge.version_check_optout import NOT_CHOSEN, version_check_unchosen
        if version_check_unchosen(paths):
            warn("Version check choice", NOT_CHOSEN)

    # The third known-exploited source is opt-in, so it being off is not a fault.
    kev = config.get("kev") if config else None
    if config and not (isinstance(kev, dict) and "vulncheck" in kev):
        info("VulnCheck KEV", "Off: known-exploited CVEs come from CISA and ENISA. A free "
             "VulnCheck community token under kev.vulncheck.token in boxmunge.yml adds theirs")

    # Backup remote
    if config:
        if config.get("backup_remote"):
            check("Backup remote configured", True)
            from boxmunge.recovery import evidence, switch
            from boxmunge.state import StateError
            try:
                if not switch.load(paths).on:
                    info("Weekly backup rehearsal",
                         "Off: `boxmunge rehearse schedule on` turns it on")
                for project in evidence.left_out(paths):
                    info("Weekly backup rehearsal", f"Off for {project}: `boxmunge rehearse "
                                                    f"schedule on {project}` turns it on")
            except StateError as e:
                warn("Weekly backup rehearsal", str(e))
        else:
            warn("Backup remote configured", "Not set — off-box sync won't work")

    # Docker
    docker_available = shutil.which("docker") is not None
    check("Docker available", docker_available)
    if docker_available:
        from boxmunge.compose_version import compose_version_problem
        problem = compose_version_problem()
        check("Docker Compose version supported", problem is None, problem or "")
        from boxmunge.engine_version import engine_version_problem
        problem = engine_version_problem()
        check("Docker Engine version supported", problem is None, problem or "")
        from boxmunge.health_checks.docker_patching import summary
        status, detail = summary(paths)
        if status == "skip" and os.geteuid() != 0:
            found = _root_result(paths, "docker-patching")
            status, detail = found.status, found.detail
        (info if status in ("ok", "skip") else warn)("Docker patching", detail)

    # age and rclone run only inside the system container (no host fallback)
    from boxmunge.system_container import connect, stale_image, SystemContainerError
    try:
        connect(paths)
        stale = stale_image(paths)
        if stale:
            warn("System container (age, rclone)", stale)
        else:
            check("System container (age, rclone)", True)
    except SystemContainerError as e:
        check("System container (age, rclone)", False, str(e))

    # Caddy container: the `caddy` service of the platform's `caddy` compose
    # project, found by its labels (no compose file to parse).
    if docker_available:
        from boxmunge import compose_inventory
        from boxmunge.docker_run import DockerError
        try:
            running = compose_inventory.running_inventory("caddy")
            check("Caddy container running", running.is_running("caddy", "caddy"))
        except DockerError as e:
            check("Caddy container running", False, str(e))
        except OSError:
            warn("Caddy container running", "Could not check")

    # Caddy config valid
    if docker_available:
        try:
            result = subprocess.run(
                ["docker", "compose", "exec", "caddy", "caddy", "validate",
                 "--config", "/etc/caddy/Caddyfile"],
                cwd=paths.caddy, capture_output=True, text=True, check=False,
                env=docker_env(),
            )
            check("Caddy config valid", result.returncode == 0,
                  result.stderr.strip() if result.returncode != 0 else "")
        except (FileNotFoundError, OSError):
            pass

    # Systemd timers (only on Linux)
    from boxmunge.health_checks.hardening import expected_timers
    for timer in expected_timers():
        timer_name = timer.removesuffix(".timer")
        try:
            result = subprocess.run(
                ["systemctl", "is-active", timer],
                capture_output=True, text=True, check=False,
            )
            is_active = result.stdout.strip() == "active"
            if is_active:
                check(f"Timer {timer_name}", True)
            else:
                warn(f"Timer {timer_name}", "Not active")
        except FileNotFoundError:
            pass  # Not on systemd — skip silently

    # Git projects whose manifest.yml or compose.yml no longer links into
    # repo/ (replaced by earlier releases' upgrades) deploy a frozen copy.
    from boxmunge.git_layout import unlinked_projects
    for name, problem in unlinked_projects(paths).items():
        check(f"Git project {name} linked to its repository", False, problem)

    from boxmunge.health_checks.disk_space import check_disk_space
    disk = check_disk_space(paths)
    if disk.status == "skip":   # Docker's directory is closed to deploy
        disk = _root_result(paths, "disk-space")
    if disk.status in ("ok", "error"):
        check("Disk space", disk.status == "ok", disk.detail)
    else:
        warn("Disk space", disk.detail)

    # Pairs like `foo` / `foo-bar` registered before project-add refused them
    # can share container names (project_registry.name_collisions).
    from boxmunge.project_registry import (
        forget_advice, overlapping_pairs, read_registry, registry_problem_message,
        unfinished_removals,
    )
    registry = read_registry(paths)
    if registry.problems:
        check("Project registry", False, registry_problem_message(registry.problems))
    for name in unfinished_removals(registry.names, paths):
        warn(f"Project {name} registered", forget_advice(name))
    pairs = overlapping_pairs(set(registry.names))
    if pairs:
        warn("Project names", "overlapping names can share container names: "
             + ", ".join(f"{a} / {b}" for a, b in pairs)
             + ". Avoid service names in the shorter project that start with the "
               "longer one's suffix (e.g. bar-* in foo next to foo-bar).")

    # Directories deploy writes (a manual `security scan`, suppressions, alert
    # throttles) that a root-run path may have created as root.
    from boxmunge.deploy_dirs import fix_command, unwritable_by_deploy
    blocked = unwritable_by_deploy(paths)
    if blocked is None:
        warn("Deploy-writable directories", "no deploy user on this host; not checked")
    for directory in blocked or []:
        check(f"Deploy can write {directory.relative_to(paths.root)}", False,
              f"{directory} is not writable by deploy, so commands in the deploy "
              f"shell fail there. Fix as the supervisor: {fix_command(directory)}")
    if blocked == []:
        check("Deploy-writable directories", True)

    from boxmunge.health_checks.userns import check_docker_userns
    userns = check_docker_userns(paths)
    if userns.status == "warn":
        warn("Docker userns remap", userns.detail)
    else:
        check("Docker userns remap", userns.status == "ok", userns.detail)

    from boxmunge.health_checks.cdn_trust import check_cdn_trust
    cdn = check_cdn_trust(paths)
    if cdn.status == "ok":
        check("CDN trust", True, cdn.detail)
    else:
        warn("CDN trust", cdn.detail)

    if docker_available:
        from boxmunge.health_checks.service_users import GUIDE, pending_declarations
        pending, unchecked = pending_declarations(paths)
        if pending:
            warn("Service users declared", f"the next deploy of each project refuses "
                 f"these registry services until manifest.yml says who they run as: "
                 f"{', '.join(pending)}. For each, add services.<svc>.security.user (with a "
                 f"reason for root or image); for a compose-only service an entry holding "
                 f"only that security block is enough and changes nothing else. The "
                 f"refusal prints the lines. See {GUIDE}")
        if unchecked:
            warn("Service users declared", "cannot check: " + "; ".join(unchecked))
        if not pending and not unchecked:
            check("Service users declared", True)

    # Report
    if as_json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            icon = {"PASS": "PASS", "FAIL": "FAIL", "WARN": "WARN", "INFO": "INFO"}[r["status"]]
            line = f"  {icon:<6} {r['name']}"
            if r["detail"]:
                line += f" — {r['detail']}"
            print(line)

    has_fail = any(r["status"] == "FAIL" for r in results)
    return 1 if has_fail else 0


def cmd_doctor(args: list[str]) -> None:
    """CLI entry point for doctor command."""
    known_flags = {"--json"}
    unknown = [a for a in args if a not in known_flags]
    if unknown:
        print(
            f"ERROR: unknown argument(s): {' '.join(unknown)}",
            file=sys.stderr,
        )
        print("Usage: boxmunge doctor [--json]", file=sys.stderr)
        sys.exit(2)

    paths = BoxPaths()
    as_json = "--json" in args
    if not as_json:
        print("boxmunge doctor")
        print("=" * 40)
    exit_code = run_doctor(paths, as_json=as_json)
    sys.exit(exit_code)
