# SPDX-License-Identifier: Apache-2.0
"""boxmunge CLI entry point — command dispatch."""

import sys
from typing import Callable

from boxmunge.termination import Terminated, sigterm_unwinds
from boxmunge.commands.argv import HELP_FLAGS
from boxmunge.commands.usage import usage_for
from boxmunge.commands.add_git_project_cmd import cmd_add_git_project
from boxmunge.commands.inbox_cmd import cmd_inbox
from boxmunge.commands.console import cmd_console
from boxmunge.commands.backup_cmd import cmd_backup, cmd_backup_all
from boxmunge.commands.backup_sync_cmd import cmd_backup_sync
from boxmunge.commands.backup_key_cmd import cmd_backup_key, cmd_backup_key_ensure
from boxmunge.commands.backup_remote_cmd import cmd_backup_remote
from boxmunge.commands.caddy_status import cmd_caddy_status
from boxmunge.commands.certs_cmd import cmd_certs
from boxmunge.commands.check import cmd_check
from boxmunge.commands.check_all import cmd_check_all
from boxmunge.commands.deploy import cmd_deploy
from boxmunge.commands.doctor import cmd_doctor
from boxmunge.commands.domains_cmd import cmd_domain, cmd_domains
from boxmunge.commands.help import cmd_help, cmd_agent_help, cmd_init_host
from boxmunge.commands.identity_cmd import cmd_identity
from boxmunge.commands.log_cmd import cmd_log
from boxmunge.commands.logs import cmd_logs
from boxmunge.commands.promote_cmd import cmd_promote
from boxmunge.commands.project_delete_cmd import cmd_project_delete
from boxmunge.commands.project_forget_cmd import cmd_project_forget
from boxmunge.commands.data_cmd import cmd_data
from boxmunge.commands.restore import cmd_restore
from boxmunge.commands.rollback import cmd_rollback
from boxmunge.commands.stage_cmd import cmd_stage
from boxmunge.commands.status import cmd_status
from boxmunge.commands.test_alert import cmd_test_alert
from boxmunge.commands.rehearse_cmd import cmd_rehearse
from boxmunge.commands.test_restore_cmd import cmd_test_restore
from boxmunge.commands.tls_log_cmd import cmd_tls_log
from boxmunge.commands.diff_cmd import cmd_diff
from boxmunge.commands.secrets_cmd import cmd_secrets
from boxmunge.commands.security_cmd import cmd_security
from boxmunge.commands.unstage_cmd import cmd_unstage
from boxmunge.commands.pause_cmd import cmd_pause
from boxmunge.commands.resume_cmd import cmd_resume
from boxmunge.commands.recover_cmd import cmd_recover
from boxmunge.commands.validate import cmd_validate
from boxmunge.commands.bundle_cmd import cmd_bundle
from boxmunge.commands.health_cmd import cmd_health
from boxmunge.commands.self_test_cmd import cmd_self_test
from boxmunge.commands.upgrade_cmd import cmd_upgrade
from boxmunge.commands.upgrade_check_cmd import cmd_upgrade_check
from boxmunge.commands.upgrade_howto_cmd import cmd_upgrade_howto
from boxmunge.commands.auto_update_cmd import cmd_auto_update
from boxmunge.commands.container_update_cmd import cmd_container_update
from boxmunge.commands.docker_patch_cmd import cmd_docker_patch
from boxmunge.commands.discover_update_cmd import cmd_discover_update
from boxmunge.commands.audit_cmd import cmd_audit_rotate, cmd_audit_seal
from boxmunge.commands.caddy_seed_cmd import cmd_supply_chain_caddy_seed
from boxmunge.commands.caddy_trust_cmd import cmd_caddy_trust_apply
from boxmunge.commands.caddy_metrics_cmd import cmd_caddy_metrics_apply
from boxmunge.commands.caddy_sites_check_cmd import cmd_caddy_sites_check
from boxmunge.commands.caddy_ingress_restore_cmd import cmd_caddy_ingress_restore
from boxmunge.commands.crowdsec_apply_cmd import cmd_crowdsec_apply
from boxmunge.commands.aide_rebaseline_cmd import cmd_aide_rebaseline
from boxmunge.commands.kev_prime_cmd import cmd_kev_prime
from boxmunge.commands.hold_cmd import cmd_hold
from boxmunge.commands.retention_apply_cmd import cmd_retention_apply
from boxmunge.commands.trust_ip_cmd import cmd_trust_ip
from boxmunge.commands.unban_cmd import cmd_unban
from boxmunge.commands.access_cmd import cmd_access
from boxmunge.commands.access_helper_cmd import cmd_access_helper
from boxmunge.commands.retention_cmd import cmd_retention
from boxmunge.commands.grandfather_cmd import cmd_supply_chain_grandfather
from boxmunge.commands.supply_chain_cmd import cmd_supply_chain
from boxmunge.commands.readiness_cmd import cmd_upgrade_readiness
from boxmunge.commands.job_runner_cmd import cmd_job_runner
from boxmunge.commands.run_job_cmd import cmd_run_job
from boxmunge.commands.job_cmd import cmd_job, cmd_jobs
from boxmunge.commands.mcp_serve_cmd import cmd_mcp_serve
from boxmunge.commands.project_cmd import cmd_project_add, cmd_project_list
from boxmunge.commands.handshake_cmd import cmd_handshake
from boxmunge.commands.stash_cmd import cmd_stash
from boxmunge.commands.install_txn_cmd import cmd_install_txn
from boxmunge.commands.staging_teardown_cmd import cmd_staging_teardown_all
from boxmunge.commands.userns_cmd import cmd_userns
from boxmunge.commands.version_cmd import cmd_version
from boxmunge.commands.ui_cmd import cmd_ui
from boxmunge.commands.plugin_deploy_cmd import cmd_plugin_deploy, cmd_plugin_rollback, cmd_plugin_status, cmd_plugin_update
from boxmunge.commands.plugin_layouts_cmd import cmd_plugin_layouts
from boxmunge.commands.plugin_runner_cmd import cmd_plugin_runner
from boxmunge.commands.plugin_cmd import cmd_plugin
from boxmunge.commands.plugin_consent_cmd import cmd_plugin_consent
from boxmunge.commands.app_keys_ensure import cmd_app_keys

# Command registry: name -> handler function
COMMANDS: dict[str, Callable[[list[str]], None]] = {
    "ui": cmd_ui,
    "identity": cmd_identity,
    "plugin": cmd_plugin,
    "plugin-consent": cmd_plugin_consent,
    "app-keys": cmd_app_keys,
    "access-helper": cmd_access_helper,
    "help": cmd_help,
    "agent-help": cmd_agent_help,
    "init-host": cmd_init_host,  # explains that init-host is the shell bootstrap
    "doctor": cmd_doctor,
    "status": cmd_status,
    "test-alert": cmd_test_alert,
    "prod-deploy": cmd_deploy,
    "inbox": cmd_inbox,
    "rollback": cmd_rollback,
    "project-delete": cmd_project_delete,
    "project-forget": cmd_project_forget,
    "data": cmd_data,
    "check": cmd_check,
    "check-all": cmd_check_all,
    "log": cmd_log,
    "logs": cmd_logs,
    "backup": cmd_backup,
    "backup-all": cmd_backup_all,
    "backup-sync": cmd_backup_sync,
    "backup-key": cmd_backup_key,
    "backup-remote": cmd_backup_remote,
    "restore": cmd_restore,
    "validate": cmd_validate,
    "caddy-status": cmd_caddy_status,
    "domains": cmd_domains,
    "domain": cmd_domain,
    "tls-log": cmd_tls_log,
    "certs": cmd_certs,
    "test-restore": cmd_test_restore,
    "rehearse": cmd_rehearse,
    "console": cmd_console,
    "add-git-project": cmd_add_git_project,
    "stage": cmd_stage,
    "promote": cmd_promote,
    "unstage": cmd_unstage,
    "pause": cmd_pause,
    "resume": cmd_resume,
    "recover": cmd_recover,
    "secrets": cmd_secrets,
    "security": cmd_security,
    "supply-chain": cmd_supply_chain,
    "diff": cmd_diff,
    "bundle": cmd_bundle,
    "health": cmd_health,
    "self-test": cmd_self_test,
    "upgrade": cmd_upgrade,
    "upgrade-howto": cmd_upgrade_howto,
    "upgrade-check": cmd_upgrade_check,
    "auto-update": cmd_auto_update,
    "container-update": cmd_container_update,
    "docker-patch": cmd_docker_patch,
    "_discover-update": cmd_discover_update,
    "_audit-seal": cmd_audit_seal,
    "_audit-rotate": cmd_audit_rotate,
    "_supply-chain-caddy-seed": cmd_supply_chain_caddy_seed,
    "_supply-chain-grandfather": cmd_supply_chain_grandfather,
    "_caddy-trust-apply": cmd_caddy_trust_apply,
    "_caddy-metrics-apply": cmd_caddy_metrics_apply,
    "_caddy-sites-check": cmd_caddy_sites_check,
    "_caddy-ingress-restore": cmd_caddy_ingress_restore,
    "_crowdsec-apply": cmd_crowdsec_apply,
    "_backup-key-ensure": cmd_backup_key_ensure,
    "_kev-prime": cmd_kev_prime,
    "_aide-rebaseline": cmd_aide_rebaseline,
    "retention-apply": cmd_retention_apply,
    "hold": cmd_hold,
    "trust-ip": cmd_trust_ip,
    "unban": cmd_unban,
    "access": cmd_access,
    "retention": cmd_retention,
    "_run-job": cmd_run_job,
    "job": cmd_job,
    "jobs": cmd_jobs,
    "_job-runner": cmd_job_runner,
    "_plugin-runner": cmd_plugin_runner,
    "plugin-deploy": cmd_plugin_deploy,
    "plugin-rollback": cmd_plugin_rollback,
    "plugin-update": cmd_plugin_update,
    "plugin-status": cmd_plugin_status,
    "plugin-layouts": cmd_plugin_layouts,
    "upgrade-readiness": cmd_upgrade_readiness,
    "mcp-serve": cmd_mcp_serve,
    "project-add": cmd_project_add,
    "project-list": cmd_project_list,
    "handshake": cmd_handshake,
    "stash": cmd_stash,
    "install-txn": cmd_install_txn,
    "staging-teardown-all": cmd_staging_teardown_all,
    "userns": cmd_userns,
    "version": cmd_version,
}


# Commands whose interruption must run their cleanup: temp files with
# plaintext, commands running inside project containers, half-applied
# deploy or upgrade state. SIGTERM unwinds these (see boxmunge.termination).
# Long-running servers (mcp-serve, console) keep the default SIGTERM action:
# unwinding them would leave the interpreter waiting on their non-daemon
# I/O threads, so they would only stop on SIGKILL.
UNWIND_ON_SIGTERM = frozenset({
    "prod-deploy", "stage", "promote", "unstage", "rollback", "project-delete", "data",
    "add-git-project", "pause", "resume", "recover", "staging-teardown-all",
    "backup", "backup-all", "restore", "test-restore", "rehearse", "self-test",
    "check", "check-all", "security", "container-update", "upgrade", "auto-update", "userns",
    "docker-patch",
    "_run-job", "_plugin-runner", "plugin-layouts", "certs", "supply-chain",
})


def _run(command: str, handler: Callable[[list[str]], None], args: list[str]) -> None:
    if command not in UNWIND_ON_SIGTERM:
        handler(args)
        return
    try:
        with sigterm_unwinds():
            handler(args)
    except Terminated as e:
        print(f"boxmunge {command}: stopped by signal {e.signum}", file=sys.stderr)
        sys.exit(128 + e.signum)


def main() -> None:
    """Main entry point for the boxmunge CLI."""
    args = sys.argv[1:]

    if not args or args[0] in HELP_FLAGS:
        cmd_help([])
        return

    if args[0] in ("--version", "-V"):
        from boxmunge.version import get_build_version
        print(f"boxmunge {get_build_version()}")
        return

    command = args[0]
    command_args = args[1:]

    handler = COMMANDS.get(command)
    if handler is None:
        print(f"ERROR: unknown command '{command}'", file=sys.stderr)
        print("Run 'boxmunge help' for usage.", file=sys.stderr)
        sys.exit(2)

    # -h/--help anywhere prints usage and exits before the handler runs, so
    # asking for help can never execute the command (audit D-17).
    if HELP_FLAGS.intersection(command_args):
        print(usage_for(command))
        sys.exit(0)

    _run(command, handler, command_args)
