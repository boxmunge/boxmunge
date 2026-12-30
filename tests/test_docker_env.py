# SPDX-License-Identifier: Apache-2.0
"""Every docker and compose subprocess runs in the one fixed environment.

Compose interpolates `${VAR}` from the process environment, so a docker
call that inherited its caller's environment could run a different model
from the one validated (see docker_run.DOCKER_ENV). The integration test
tests/integration/test_compose_env.py proves the resolved models match.
These tests prove no spawn escapes the fixed environment: every process
spawn in src/boxmunge passes env=docker_env() or is classified as not
docker, wherever its argv was built.
"""
from __future__ import annotations

import ast
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from boxmunge import docker_run

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
_SPAWNERS = {
    "subprocess": {"run", "Popen", "call", "check_call", "check_output",
                   "getoutput", "getstatusoutput"},
    "os": {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl",
           "execle", "execlp", "execlpe", "spawnv", "spawnve", "spawnvp",
           "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
           "posix_spawn", "posix_spawnp"},
    "asyncio": {"create_subprocess_exec", "create_subprocess_shell"},
    "pty": {"spawn"},
}
_SPAWN_MODULES = set(_SPAWNERS) | {"asyncio.subprocess"}

# Every process spawn in src/boxmunge either passes env=docker_env() or is
# listed here, keyed (file, function, program), with why it is not docker.
# A new spawn site fails test_every_spawn_is_classified until it is one or
# the other. "?" is a program the scan cannot read from the source.
NOT_DOCKER = {
    ("identity_client.py", "_run", "?"): "fixed identity helper wrapper, directly or via sudo -n with a fixed environment; never invokes Docker",
    ("identity_client.py", "slot_version", "?"): "runs a slot's boxmunge-server --version with a fixed environment; never invokes Docker",
    ("aide_rebaseline.py", "_run", "?"): "AIDE itself (/usr/bin/aide with root's fixed aide.conf), never Docker",
    ("aide_audit.py", "_rules_up_to_date", "?"): "augenrules --check, PATH and LC_ALL only; never Docker",
    ("aide_packages.py", "_dpkg", "?"): "dpkg -S and dpkg --verify for the AIDE rebaseline, with PATH and LC_ALL only; never Docker",
    ("health_checks/ipv6_edge.py", "has_default_route6", "ip"): "iproute2's IPv6 route table, not Docker",
    ("app_keys_client.py", "ensure", "?"): "fixed app-key wrapper, directly or via sudo -n with a scrubbed environment; its remap checks construct their own Docker environment",
    ("access_client.py", "call", "sudo"): "deploy's access request, add and revoke: sudo -n of root's fixed boxmunge-access wrapper with a fixed environment; never invokes Docker",
    ("ui_enable.py", "run_helper", "sudo"): "deploy's ui enable and ui theme install/remove: sudo -n of root's fixed boxmunge-ui wrapper with a fixed environment; root's enable builds its own Docker environment",
    ("commands/docker_patch_cmd.py", "_now_as_deploy", "sudo"): "deploy's docker-patch --now: sudo -n of root's fixed boxmunge-docker-patch wrapper with a fixed environment; the patch runs as a root system unit",
    ("consent_snapshot_client.py", "update", "?"): "root consent snapshot wrapper, directly or via sudo -n with a fixed environment; only publishes/removes root metadata, never invokes Docker",
    ("plugin_backend.py", "_gate_user", "groupadd"): "creates the gate host group at its mapped uid; no Docker or compose invocation",
    ("plugin_backend.py", "_gate_user", "useradd"): "creates the gate host identity without a home or login shell; no Docker or compose invocation",
    ("plugin_host.py", "systemctl", "systemctl"): "manages the fixed plugin and gate systemd units; container commands use docker_run separately",
    ("log_bounds/host.py", "run", "?"): "systemctl, journalctl and fail2ban-client for the log retention bounds; never talks to Docker",
    ("log_bounds/host.py", "crowdsec_check", "crowdsec"): "crowdsec -t, CrowdSec's own config test; never talks to Docker",
    ("health_checks/jobs_runner.py", "unit_states", "?"): "systemctl show of the jobs units; never talks to Docker",
    ("gate_heal.py", "unit_state", "systemctl"): "systemctl show of the gate and docker.service units; never talks to Docker",
    ("health_checks/app_admin.py", "unit_state", "systemctl"): "systemctl show of the admin socket restore unit and worker socket; never talks to Docker",
    ("health_checks/plugin_runner.py", "unit_states", "systemctl"): "systemctl show of the plugin runner units; never talks to Docker",
    ("userns/autocommit.py", "fresh_health", "?"): "boxmunge-server health --json, the fresh report the automatic commit reads; that process builds its own docker_env() for any Docker call",
    ("api/job_runner.py", "_spawn_worker", "?"): "boxmunge-server _run-job <id>: the job worker, which builds its own docker_env() for any compose call",
    ("as_deploy.py", "run_as_deploy", "?"): "the manifest's pre_deploy hook, and git in the project's repo or the slot's clone",
    ("as_deploy.py", "read_as_deploy", "?"): "git cat-file in the project's repo, its output bounded (git_slot._git_bytes)",
    ("signer_client.py", "_run", "?"): "the backup signer's root wrapper (env -i inside), as root or through sudo -n; never talks to Docker",
    ("ssh_signing.py", "_run", "?"): "ssh-keygen -Y sign/verify and key generation, with PATH and LC_ALL only; never talks to Docker",
    ("bounded_run.py", "run_bounded", "?"): "the caller's argv and env; service_exec passes docker_env()",
    ("access/render_unit.py", "_start", "systemctl"): "starts the unit that writes deploy's SSH keys, and waits for it; never talks to Docker",
    ("commands/autofix_queue_cmd.py", "start_autofix_unit", "systemctl"): "starts the autofix unit without waiting",
    ("commands/auto_update_cmd.py", "run_auto_update", "?"): "execs the upgrade shim, whose boxmunge-server scrubs its own docker calls",
    ("userns/soak_faults.py", "running_faults", "systemctl"): "reads whether crowdsec.service is enabled and active for the userns soak; never talks to Docker",
    ("recovery/select.py", "_sync_running", "systemctl"): "reads whether the backup-sync unit is running; never talks to Docker",
    ("userns/preflight.py", "_interrupted_recovery", "systemctl"): "reads whether boxmunge-health.timer has a next elapse, so the interrupted-upgrade refusal only promises recovery that is scheduled; never talks to Docker",
    ("cdn_trust.py", "apply", "systemctl"):"reloads CrowdSec after its allowlist changes; never talks to Docker",
    ("fail2ban_trust.py", "_client", "fail2ban-client"): "reloads fail2ban and lifts its bans on one address; never talks to Docker",
    ("fail2ban_trust.py", "_running", "systemctl"): "whether fail2ban is active; never talks to Docker",
    ("crowdsec_policy.py", "apply", "systemctl"): "reloads CrowdSec after its policy changes; never talks to Docker",
    ("crowdsec_decisions.py", "stopped", "systemctl"): "reads whether crowdsec.service is stopped; never talks to Docker",
    ("crowdsec_decisions.py", "_cscli", "?"): "runs cscli (CrowdSec's CLI) as root; never talks to Docker",
    ("crowdsec_online_run.py", "cscli", "cscli"): "cscli's hub and central API steps, with PATH and LC_ALL only; never talks to Docker",
    ("retention/journal.py", "_merged_conf", "systemd-analyze"): "reads journald's merged configuration; never talks to Docker",
    ("retention/journal.py", "first_entry", "journalctl"): "reads the journal's first entry, read-only; never talks to Docker",
    ("commands/doctor.py", "run_doctor", "systemctl"): "reads timer state",
    ("commands/logs.py", "_show_host_logs", "journalctl"): "reads the journal",
    ("commands/upgrade_check_cmd.py", "_check", "?"): "sudo to the upgrade shim's check verb",
    ("commands/upgrade_howto_cmd.py", "_fetch_notes", "?"): "sudo to the upgrade shim's guide verb",
    ("cve/scanner.py", "refresh_db", "trivy"): "trivy DB download; never reads project compose files, needs HOME for its cache",
    ("cve/scanner.py", "scan_image", "trivy"): "trivy scans an image from the daemon; never reads project compose files",
    ("cve/scanner.py", "trivy_version_key", "trivy"): "`trivy version` names Trivy and its DB; it does not talk to Docker or read compose files",
    ("cve/scanner.py", "_db_missing", "trivy"): "`trivy version` says whether a DB exists; it does not talk to Docker or read compose files",
    ("health_checks/hardening.py", "_run", "?"): "host hardening probes (ufw, systemctl, sshd) with an sbin PATH",
    ("mcp_tools.py", "run_subprocess_tool", "?"): "runs the upgrade shim argv",
    ("os_updates.py", "_systemctl", "systemctl"): "reads apt timer and unit state",
    ("engine_version.py", "_from_docker_repo", "dpkg-query"): "whether docker-ce is installed, in a fixed environment",
    ("docker_packages.py", "_apt", "?"): "apt-cache policy and apt-mark showhold of the Docker packages, in a fixed environment",
    ("docker_patch.py", "_busy", "systemctl"): "systemctl is-active of the jobs a Docker patch waits for",
    ("docker_patch_steps.py", "_apt", "?"): "apt-get update/install of the Docker packages, in a fixed noninteractive environment",
    ("sftp_receive.py", "main", "?"): "execs OpenSSH sftp-server",
    ("supply_chain/verify.py", "verify_image", "?"): "cosign verify, not docker; its env is the deliberate allowlist built by _child_env",
    ("shell.py", "handle_scp_upload", "/usr/bin/scp"): "receives an upload into the inbox",
    ("shell.py", "run_command", "boxmunge-server"): "boxmunge-server scrubs its own docker calls",
    ("shell_scope.py", "run_scoped", "boxmunge-server"): "the same boxmunge-server commands for a project key; boxmunge-server scrubs its own docker calls",
    ("shell.py", "_run_upgrade", "?"): "runs the upgrade shim or boxmunge-server upgrade",
    ("userns/daemon_ctl.py", "_systemctl", "systemctl"): "stops and starts docker.service and the boxmunge timers",
    ("userns/switch.py", "_checked", "?"): "useradd/usermod: creates the remap identity",
    ("userns/switch.py", "create_identity", "id"): "asks whether the remap identity exists",
    ("userns/switch.py", "drop_bridges", "ip"): "deletes a stopped daemon's bridge interfaces",
    ("userns/steps.py", "crowdsec_tails_caddy", "systemctl"): "restarts CrowdSec after the switch",
    ("userns/orphans.py", "gnu_tar_problem", "tar"): "tar --version: is the host's tar GNU tar; never talks to Docker",
    ("version.py", "get_build_version", "git"): "reads the source commit",
    ("identity/apply_recheck.py", "_systemctl", "systemctl"): "asks about and starts the fixed identity job units; never talks to Docker",
    ("identity/service.py", "systemctl", "systemctl"): "starts, stops and asks the fixed identity service and timer units; its Docker calls pass docker_env()",
    ("health_checks/identity.py", "_unit_state", "systemctl"): "systemctl is-active of the fixed identity service unit; never talks to Docker",
    ("health_checks/identity.py", "_unit_enabled", "systemctl"): "systemctl is-enabled of the fixed identity service unit; never talks to Docker",
    ("self_test_schedule.py", "_service_state", "?"): "systemctl show of the fixed weekly self-test service unit; never talks to Docker",
}

PARENT_ENVS = [
    {"PATH": "/usr/bin:/bin", "HOME": "/home/deploy", "USER": "deploy",
     "SSH_CONNECTION": "192.0.2.10 50022 192.0.2.20 922"},
    {"PATH": "/usr/sbin:/usr/bin", "HOME": "/root", "INVOCATION_ID": "6f1c0a9e",
     "JOURNAL_STREAM": "8:41234", "COMPOSE_PROFILES": "debug",
     "DOCKER_HOST": "tcp://192.0.2.99:2375"},
]


def _is_spawn(call: ast.Call) -> bool:
    f = call.func
    if not isinstance(f, ast.Attribute):
        return False
    if f.attr in ("subprocess_exec", "subprocess_shell"):  # loop.subprocess_*
        return True
    return isinstance(f.value, ast.Name) and f.attr in _SPAWNERS.get(f.value.id, ())


def _program(node: ast.AST | None, func: ast.AST) -> str:
    """argv[0] as written in the source, or "?"."""
    if isinstance(node, ast.Starred):
        node = node.value
    if isinstance(node, ast.BinOp):
        node = node.left
    if isinstance(node, ast.List) and node.elts:
        first = node.elts[0]
        return first.value if isinstance(first, ast.Constant) else "?"
    if isinstance(node, ast.Call):
        f = node.func
        name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", "")
        return "docker" if name == "compose_command" else "?"
    if isinstance(node, ast.Name):
        for n in ast.walk(func):
            if (isinstance(n, ast.Assign) and n.value is not node and any(
                    isinstance(t, ast.Name) and t.id == node.id for t in n.targets)):
                return _program(n.value, func)
    return "?"


def _uses_docker_env(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "env":
            v = kw.value
            return (isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
                    and v.func.id == "docker_env")
    return False


def _spawn_sites() -> list[tuple[tuple[str, str, str], bool, int]]:
    """((file, function, program), passes docker_env, line) per spawn."""
    sites = []
    for path in sorted(SRC.rglob("*.py")):
        rel = str(path.relative_to(SRC))
        tree = ast.parse(path.read_text())
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(func):
                if isinstance(call, ast.Call) and _is_spawn(call):
                    argv = call.args[0] if call.args else None
                    key = (rel, func.name, _program(argv, func))
                    sites.append((key, _uses_docker_env(call), call.lineno))
    return sites


def test_every_spawn_is_classified() -> None:
    unclassified = [f"{k[0]}:{line} {k[1]}() runs {k[2]!r}"
                    for k, scrubbed, line in _spawn_sites()
                    if not scrubbed and k not in NOT_DOCKER]
    assert not unclassified, (
        "process spawns that neither pass env=docker_env() nor are listed in "
        f"NOT_DOCKER with a reason: {unclassified}"
    )


def test_docker_is_never_classified_as_not_docker() -> None:
    assert not [k for k in NOT_DOCKER if k[2] == "docker"]


def test_not_docker_entries_are_current() -> None:
    present = {k for k, scrubbed, _ in _spawn_sites() if not scrubbed}
    stale = sorted(set(NOT_DOCKER) - present)
    assert not stale, f"NOT_DOCKER lists spawns that no longer exist: {stale}"


def test_spawn_functions_are_not_imported_under_other_names() -> None:
    """The scan matches `subprocess.run(...)` etc.; an aliased import would hide one."""
    aliased = []
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module in _SPAWN_MODULES:
                names = {a.name for a in node.names}
                if node.module != "os" or names & _SPAWNERS["os"]:
                    aliased.append(f"{path.relative_to(SRC)}:{node.lineno}")
            if isinstance(node, ast.Import):
                aliased += [f"{path.relative_to(SRC)}:{node.lineno}" for a in node.names
                            if a.name in _SPAWN_MODULES and a.asname]
    assert not aliased, f"import the module, not its spawn functions: {aliased}"


def test_docker_env_is_fixed_and_minimal() -> None:
    env = docker_run.docker_env()
    assert set(env) == {"PATH", "LANG"}
    env["X"] = "1"
    assert "X" not in docker_run.docker_env()


@pytest.mark.parametrize("parent", PARENT_ENVS)
def test_captured_run_ignores_the_caller_environment(monkeypatch, parent) -> None:
    for key, value in parent.items():
        monkeypatch.setenv(key, value)
    done = subprocess.CompletedProcess([], 0, "", "")
    with patch("boxmunge.docker_run.subprocess.run", return_value=done) as run:
        docker_run.run(["docker", "compose", "config"], capture=True)
    assert run.call_args.kwargs["env"] == dict(docker_run.DOCKER_ENV)


@pytest.mark.parametrize("parent", PARENT_ENVS)
def test_streaming_run_ignores_the_caller_environment(monkeypatch, parent) -> None:
    for key, value in parent.items():
        monkeypatch.setenv(key, value)
    proc = MagicMock(returncode=0, stderr=iter(()))
    with patch("boxmunge.docker_run.subprocess.Popen", return_value=proc) as popen:
        docker_run.run(["docker", "compose", "up", "-d"])
    assert popen.call_args.kwargs["env"] == dict(docker_run.DOCKER_ENV)
