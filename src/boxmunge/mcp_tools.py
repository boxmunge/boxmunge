# SPDX-License-Identifier: Apache-2.0
"""MCP tool wrapper functions — each wraps an existing boxmunge CLI command.

These are consumed by mcp_server.py which registers them as MCP tools.
"""

import subprocess
from typing import TYPE_CHECKING, Any, Callable

from boxmunge.commands.capture import capture_tool_call
from boxmunge.paths import BoxPaths

if TYPE_CHECKING:
    from boxmunge.commands.log_cmd import LogRead


def run_subprocess_tool(argv: list[str], env: dict[str, str] | None = None) -> dict[str, Any]:
    """Run a command with no stdin, returning its merged output as messages."""
    result = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, check=False, env=env,
    )
    return {
        "success": result.returncode == 0,
        "exit_code": result.returncode,
        "data": {},
        "messages": (result.stdout or "").splitlines(),
    }


def confirm_required(action: str, confirm: object) -> dict[str, Any] | None:
    """Refuse a destructive tool call unless confirm is literally True."""
    if confirm is True:
        return None
    return {
        "success": False,
        "exit_code": 2,
        "data": {},
        "messages": [
            f"ERROR: {action} overwrites the project's current state. "
            f"Call again with confirm=true to proceed."
        ],
    }


# ---------------------------------------------------------------------------
# Lazy BoxPaths singleton
# ---------------------------------------------------------------------------

_paths: BoxPaths | None = None


def _get_paths() -> BoxPaths:
    global _paths
    if _paths is None:
        _paths = BoxPaths()
    return _paths


# ---------------------------------------------------------------------------
# Tool functions — each wraps an existing run_* / cmd_* function
# ---------------------------------------------------------------------------

def _as_agent(run: Callable[[], int]) -> int:
    """*run* with the releases it switches attributed to the MCP agent (deploy_meta)."""
    from boxmunge.deploy_meta import agent
    with agent():
        return run()


def _with_dns_pending(given: bool, run: Callable[[], int]) -> Callable[[], int]:
    """*run* with --dns-pending given or not (dns_preflight)."""
    from boxmunge.dns_preflight import dns_pending

    def call() -> int:
        with dns_pending(given):
            return run()
    return call


def _tool_prod_deploy(project: str, ref: str | None = None, dry_run: bool = False,
                      no_pull: bool = False, redeploy: bool = False,
                      dns_pending: bool = False) -> dict:
    from boxmunge.commands.deploy import run_deploy
    paths = _get_paths()
    return capture_tool_call(_with_dns_pending(dns_pending, lambda: _as_agent(lambda: run_deploy(
        project, paths, ref=ref, no_snapshot=False, dry_run=dry_run,
        pull=not no_pull, redeploy=redeploy))))


def _tool_stage(project: str, ref: str | None = None,
                dry_run: bool = False, no_pull: bool = False,
                dns_pending: bool = False) -> dict:
    from boxmunge.commands.stage_cmd import run_stage
    paths = _get_paths()
    return capture_tool_call(_with_dns_pending(dns_pending, lambda: run_stage(
        project, paths, ref=ref, dry_run=dry_run, pull=not no_pull)))


def _tool_promote(project: str, dry_run: bool = False, no_pull: bool = False,
                  dns_pending: bool = False) -> dict:
    from boxmunge.commands.promote_cmd import run_promote
    paths = _get_paths()
    return capture_tool_call(_with_dns_pending(dns_pending, lambda: _as_agent(lambda: run_promote(
        project, paths, dry_run=dry_run, pull=not no_pull))))


def _tool_certs_retry(project: str, dns_pending: bool = False) -> dict:
    from boxmunge.commands.certs_cmd import run_certs_retry
    paths = _get_paths()
    return capture_tool_call(lambda: run_certs_retry(project, paths, pending=dns_pending))


def _tool_unstage(project: str, dry_run: bool = False) -> dict:
    from boxmunge.commands.unstage_cmd import run_unstage
    paths = _get_paths()
    return capture_tool_call(
        lambda: run_unstage(project, paths, dry_run=dry_run))


def _tool_rollback(project: str, confirm: object = False) -> dict:
    refusal = confirm_required("rollback", confirm)
    if refusal:
        return refusal
    from boxmunge.commands.rollback import run_rollback
    paths = _get_paths()
    return capture_tool_call(
        lambda: _as_agent(lambda: run_rollback(project, paths, yes=True)))


def _tool_check(project: str, verbose: bool = True) -> dict:
    from boxmunge.commands.check import run_check
    paths = _get_paths()
    return capture_tool_call(
        lambda: run_check(project, paths, verbose=verbose))


def _tool_backup(project: str) -> dict:
    from boxmunge.commands.backup_cmd import run_backup
    from boxmunge.probation import end_probation_for_backup
    paths = _get_paths()

    def requested_backup() -> int:
        end_probation_for_backup(paths)
        return run_backup(project, paths)
    return capture_tool_call(requested_backup)


def _tool_restore(project: str, snapshot: str | None = None,
                  confirm: object = False) -> dict:
    refusal = confirm_required("restore", confirm)
    if refusal:
        return refusal
    from boxmunge.commands.restore import run_restore
    paths = _get_paths()
    return capture_tool_call(
        lambda: run_restore(project, paths, snapshot=snapshot, yes=True))


def _tool_validate(project: str) -> dict:
    from boxmunge.commands.validate import run_validate
    paths = _get_paths()
    return capture_tool_call(lambda: run_validate(project, paths))


def _tool_secrets(args: list[str]) -> dict:
    from boxmunge.commands.secrets_cmd import run_secrets
    paths = _get_paths()
    return capture_tool_call(lambda: run_secrets(args, paths))


def _tool_upgrade(version: str | None = None) -> dict:
    """Same path as the deploy shell's `upgrade`: sudo to the root shim,
    which verifies the release signature, swaps venvs and runs probation."""
    from boxmunge.release_version import ReleaseVersionError
    from boxmunge.upgrade_shim import shim_command
    try:
        argv = shim_command(_get_paths(), target=version)
    except ReleaseVersionError as e:
        return {"success": False, "exit_code": 2, "data": {},
                "messages": [f"ERROR: version must be a release (X.Y.Z or X.Y.Z-rc.N): {e}"]}
    return run_subprocess_tool(argv)


def _server_command(command: str, version: str | None, as_json: bool) -> list[str]:
    return (["boxmunge-server", command] + (["--version", version] if version is not None else [])
            + (["--json"] if as_json else []))


def _tool_upgrade_howto(version: str | None = None, as_json: bool = False) -> dict:
    """As the deploy shell's `upgrade-howto`: it fetches the signed notes
    through the shim's guide verb itself."""
    return run_subprocess_tool(_server_command("upgrade-howto", version, as_json))


def _tool_upgrade_check(version: str | None = None, as_json: bool = False) -> dict:
    """As the deploy shell's `upgrade-check`: it runs the shim's check verb
    itself, which can take several minutes."""
    return run_subprocess_tool(_server_command("upgrade-check", version, as_json))


def _tool_self_test(as_json: bool = False) -> dict:
    from boxmunge.commands.self_test_cmd import run_self_test
    paths = _get_paths()
    return capture_tool_call(
        lambda: run_self_test(paths, as_json=as_json))


# --- Health: structured data ---

def _run_health_checks(paths: BoxPaths) -> tuple[int, dict]:
    """Run all health checks, return (exit_code, data_dict)."""
    from boxmunge.commands.health_cmd import collect_health
    report = collect_health(paths)
    data = {
        "healthy": report.exit_code == 0,
        "checks": [
            {"name": c.name, "status": c.status, "detail": c.detail}
            for c in report.checks
        ],
    }
    return report.exit_code, data


def _tool_health() -> dict:
    paths = _get_paths()
    exit_code, data = _run_health_checks(paths)
    return {
        "success": exit_code == 0,
        "exit_code": exit_code,
        "data": data,
        "messages": [],
    }


# --- Log: structured data ---

LOG_TAIL = 50


def _tool_log(project: str | None = None, component: str | None = None,
              level: str | None = None, since: str | None = None,
              tail: int = LOG_TAIL) -> dict:
    from boxmunge.commands.log_cmd import parse_since, query_log
    if since is not None:
        try:
            parse_since(since)
        except ValueError as e:
            return {"success": False, "exit_code": 2, "data": {},
                    "messages": [f"ERROR: log: since: {e}"]}
    return log_result(query_log(
        _get_paths(), project=project, component=component,
        level=level, since=since, tail=tail))


def log_result(read: "LogRead") -> dict:
    """As the CLI's `log`: torn lines are reported and fail the call."""
    return {
        "success": not read.torn,
        "exit_code": 1 if read.torn else 0,
        "data": {"entries": read.entries},
        "messages": [f"WARNING: {torn}" for torn in read.torn],
    }


# --- Domains and TLS log: the observe actions, structured ---

def _tool_domains(project: str | None = None) -> dict:
    from boxmunge.commands.action_call import mcp_result
    from boxmunge.commands.domains_cmd import domain_problems
    result = mcp_result("domains.list", {} if project is None else {"project": project},
                        _get_paths())
    if not result["success"]:
        return result
    # As the CLI's `domains`: a project whose domains are unknown fails the call.
    problems = domain_problems(result["data"])
    return {**result, "success": not problems, "exit_code": 1 if problems else 0,
            "messages": [f"WARNING: {p}" for p in problems]}


def _tool_domain(name: str) -> dict:
    from boxmunge.commands.action_call import mcp_result
    return mcp_result("domain.lookup", {"domain": name}, _get_paths())


def _tool_tls_log(project: str, domain: str | None = None, since: str | None = None) -> dict:
    from boxmunge.commands.action_call import mcp_result
    params = {"project": project, "domain": domain, "since": since}
    return mcp_result("project.tls_log", {k: v for k, v in params.items() if v is not None},
                      _get_paths())


# --- Identity: the realms and a project's status. Never invite or members
# (a bearer enrolment link; personal data): those are terminal-only. ---

def _tool_identity_realms() -> dict:
    from boxmunge.commands.action_call import mcp_result
    return mcp_result("identity.realms", {}, _get_paths())


def _tool_identity_status(project: str) -> dict:
    from boxmunge.commands.action_call import mcp_result
    return mcp_result("identity.status", {"project": project}, _get_paths())


# --- Access: what any key may do, for itself ---

def _tool_access_whoami() -> dict:
    from boxmunge.commands.action_call import mcp_result
    return mcp_result("access.whoami", {}, _get_paths())


def _tool_access_requests() -> dict:
    from boxmunge.commands.action_call import mcp_result
    return mcp_result("access.requests", {}, _get_paths())


def _tool_access_request(change: str, name: str, on_project: str | None = None, **options: Any) -> dict:
    """The command's options, as arguments. `project` always names one that the key holds,
    and a request may name another, so it is `on_project` here."""
    from boxmunge.access.request_kinds import CHANGES
    from boxmunge.commands import access_requests_cmd as command
    from boxmunge.commands.action_call import mcp_result
    given = {f"--{option.replace('_', '-')}": value for option, value in {**options, "project": on_project}.items()
             if value is not False and value is not None}
    try:
        problem = command.misfit(change, given) if change in CHANGES else f"change is one of: {', '.join(CHANGES)}"
        if problem:
            raise ValueError(problem)
        values = command.request_values(change, name, given)
    except ValueError as exc:
        return {"success": False, "exit_code": 2, "data": {}, "messages": [f"ERROR: {exc}"]}
    values = {key: value for key, value in values.items() if value is not None}
    return mcp_result("access.request", {"change": change, "values": values}, _get_paths())


# --- Supply chain: the views, and the decisions an agent may make ---

def _tool_supply_chain(project: str | None = None) -> dict:
    from boxmunge.commands.action_call import mcp_result
    result = (mcp_result("supply_chain.summary", {}, _get_paths()) if project is None
              else mcp_result("supply_chain.project", {"project": project}, _get_paths()))
    unreadable = result["data"].get("unreadable", []) if result["success"] else []
    if not unreadable:
        return result
    # As the CLI's `supply-chain`: a target that cannot be read fails the call.
    return {**result, "success": False, "exit_code": 1,
            "messages": [f"WARNING: {u['target'] or 'box'}: {u['error']}" for u in unreadable]}


def _decision(action: str, params: dict[str, Any]) -> dict:
    """Queue the decision's job as the caller and follow it to the end."""
    from boxmunge.commands import supply_chain_decide
    given = {k: v for k, v in params.items() if v is not None}
    return capture_tool_call(lambda: supply_chain_decide.run_decision_over_mcp(
        action, given, _get_paths()))


def _tool_supply_chain_pin(project: str, service: str, reason: str) -> dict:
    return _decision("supply_chain.pin",
                     {"project": project, "service": service, "reason": reason})


def _tool_supply_chain_unpin(project: str, service: str) -> dict:
    return _decision("supply_chain.unpin", {"project": project, "service": service})


def _tool_supply_chain_approve(project: str, service: str | None = None) -> dict:
    return _decision("supply_chain.approve", {"project": project, "service": service})


def _tool_supply_chain_trust(project: str, publisher: str, issuer: str, subject_regexp: str,
                             match_prefix: str, reason: str, attestation: str,
                             source_repository: str | None = None) -> dict:
    params = {"project": project, "name": publisher, "issuer": issuer,
              "subject_regexp": subject_regexp, "match_prefix": match_prefix,
              "reason": reason, "attestation": attestation}
    if source_repository is not None:
        params["source_repository"] = source_repository
    return _decision("supply_chain.trust", params)


def _tool_supply_chain_untrust(project: str, id: str) -> dict:
    return _decision("supply_chain.untrust", {"project": project, "id": id})


# --- cmd_* wrappers (catch SystemExit) ---

def _tool_status() -> dict:
    from boxmunge.commands.status import cmd_status

    def wrapper() -> int:
        try:
            cmd_status(["--json"])
            return 0
        except SystemExit as e:
            return e.code or 0
    return capture_tool_call(wrapper)


def _tool_inbox(project: str | None = None) -> dict:
    from boxmunge.commands.inbox_cmd import cmd_inbox

    def wrapper() -> int:
        args = [project] if project else []
        try:
            cmd_inbox(args)
            return 0
        except SystemExit as e:
            return e.code or 0
    return capture_tool_call(wrapper)


def _tool_agent_help(topic: str | None = None) -> dict:
    from boxmunge.commands.help import cmd_agent_help

    def wrapper() -> int:
        args = [topic] if topic else []
        try:
            cmd_agent_help(args)
            return 0
        except SystemExit as e:
            return e.code or 0
    return capture_tool_call(wrapper)


def _tool_project_add(name: str) -> dict:
    from boxmunge.project_registry import add_project
    paths = _get_paths()
    def do_add() -> int:
        enrolled = add_project(name, paths)
        print(f"Project '{name}' registered.")
        return 0 if enrolled else 1
    return capture_tool_call(do_add)


def _tool_project_delete(name: str, yes: bool = False) -> dict:
    from boxmunge.commands.project_delete_cmd import run_project_delete
    if yes is not True:
        return {"success": False, "exit_code": 2, "data": {}, "messages": [
            f"ERROR: project_delete permanently deletes '{name}'. "
            f"Call again with yes=true to proceed."]}
    paths = _get_paths()
    return capture_tool_call(lambda: run_project_delete(name, paths, yes=True))


def _tool_project_list_mcp() -> dict:
    from boxmunge.project_registry import ProjectRegistryError, load_registered_projects
    paths = _get_paths()
    try:
        projects = sorted(load_registered_projects(paths))
    except ProjectRegistryError as e:
        return {"success": False, "exit_code": 1, "data": {},
                "messages": [f"ERROR: {e}"]}
    return {
        "success": True,
        "exit_code": 0,
        "data": {"projects": projects},
        "messages": [],
    }


def _tool_handshake() -> dict:
    from boxmunge.commands.handshake_cmd import run_handshake
    data = run_handshake()
    return {
        "success": True,
        "exit_code": 0,
        "data": data,
        "messages": [],
    }
