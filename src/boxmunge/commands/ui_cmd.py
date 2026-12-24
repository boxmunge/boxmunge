# SPDX-License-Identifier: Apache-2.0
"""SSH-only UI setup, passkey enrollment and recovery."""
import json
import os
import sys
import time

from boxmunge.api.actions import build_registry
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal, PrincipalKind
from boxmunge.api.result import ActionError
from boxmunge.commands.action_call import session_principal
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.userns.offset import RemapError
from boxmunge import ui_config


def cmd_ui(args):
    # As install.sh and the upgrade shim: what Docker, systemd and useradd
    # make for us is not trimmed by a strict (CIS 077) operator umask. Our own
    # modes are set exactly anyway (plugin_host.exact_mode).
    os.umask(0o022)
    try:
        run(args, BoxPaths())
    except (ValueError, OSError, StateError, ActionError, RemapError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def setup_locked(paths, host):
    """Set up keys and the host listener while the caller holds upgrade.lock."""
    ui_config.setup(paths, host)
    from boxmunge.plugin_access import BoxConsent
    BoxConsent.create_empty(paths)
    from boxmunge.plugin_host import systemctl
    systemctl("enable", "--now", "boxmunge-apid-worker.socket")
    print("UI keys created. Install the gate, then run ui enroll over SSH.")


def _owner(paths) -> Principal:
    """Whoever runs this, before anything speaks to the root service for them."""
    principal = session_principal(paths)
    if principal.kind is not PrincipalKind.OPERATOR:
        raise PermissionError("ui is the owner's; a project key may not run it.")
    return principal


def run(args, paths):
    if not args:
        usage_error("ui", "Choose enable, setup, enroll, enrollment, passkeys, walls, theme, or auth-host.")
    from boxmunge.api import root_state
    from boxmunge.api.local_rpc import Operator
    remote = os.geteuid() != root_state.OWNER
    if args[0] == "enable":
        parsed = parse_args("ui", args[1:], min_positional=1, max_positional=1, flags={"--all-projects"})
        from boxmunge.ui_enable import enable
        enable(paths, parsed.positional[0], all_projects=parsed.has("--all-projects"))
    elif args[0] == "setup":
        parsed = parse_args("ui", args[1:], options={"--auth-host"})
        if not parsed.get("--auth-host"):
            usage_error("ui", "setup needs --auth-host auth.example.com")
        from boxmunge.lock_file import root_lock
        from boxmunge.ui_config import check_setup_caller
        check_setup_caller(paths, parsed.get("--auth-host"))
        def waiting():
            print("Waiting for the running upgrade to finish...", flush=True)
        with root_lock(paths, paths.upgrade_lock, on_wait=waiting):
            setup_locked(paths, parsed.get("--auth-host"))
    elif args[0] == "teardown":
        parsed = parse_args("ui", args[1:], flags={"--yes"})
        if os.geteuid() != 0:
            raise PermissionError("UI teardown needs sudo boxmunge-server ui teardown.")
        from boxmunge.commands.confirm import confirm
        print("This stops the gate and API units and removes UI keys, passkeys, sessions and status screen support, including root denials. Remove plugins and app keys first.")
        if not parsed.has("--yes") and not confirm("ui teardown"):
            raise SystemExit(1)
        from boxmunge.ui_teardown import teardown
        from boxmunge.lock_file import root_lock
        with root_lock(paths, paths.upgrade_lock):
            teardown(paths)
        print("UI services and keys removed. The platform can now be downgraded after the usual checks.")
    elif args[:2] == ["auth-host", "set"]:
        parsed = parse_args("ui", args[2:], max_positional=1)
        if len(parsed.positional) != 1:
            usage_error("ui", "auth-host set needs one hostname")
        from boxmunge.lock_file import root_lock
        from boxmunge.plugin_store import heal_installed, installed
        with root_lock(paths, paths.upgrade_lock):
            ui_config.set_auth_host(paths, parsed.positional[0])
            heal_installed(paths)  # re-renders the UI sites when plugins are registered
            if not installed(paths):
                # No plugin: still move the sign-in site off the old host.
                from boxmunge.plugin_backend import DockerPluginBackend
                DockerPluginBackend(paths).reroute({})
            # The gate reads its host map only at start: recreate it (and
            # restart the API services) so sign-in moves to the new host now.
            from boxmunge.platform_services import restart
            restart(paths)
        print("Auth host changed. Every passkey must be enrolled again with ui enroll.")
    elif args[:1] == ["walls"]:
        from boxmunge.commands.ui_walls import run as run_walls
        run_walls(args[1:], paths)
    elif args[:1] == ["theme"]:
        from boxmunge.commands.ui_theme import run_theme
        run_theme(args[1:], paths)
    elif args[:1] == ["app-keys"]:
        from boxmunge.commands.ui_app_keys import run_app_keys
        run_app_keys(args[1:], paths)
    elif args[:2] == ["sessions", "list"]:
        parsed = parse_args("ui", args[2:], flags={"--json"})
        _owner(paths)
        records = Operator().sessions()
        print(json.dumps(records, indent=2) if parsed.has("--json") else
              "\n".join(f"{record['id']}  {record['host']}  {record['credential']}" for record in records) or "No browser sessions.")
    elif args[:2] == ["sessions", "revoke"]:
        parsed = parse_args("ui", args[2:], max_positional=1)
        if len(parsed.positional) != 1:
            usage_error("ui", "sessions revoke needs one id from ui sessions list")
        _owner(paths)
        Operator().revoke_session(parsed.positional[0])
        print("Browser session revoked. Its unused session proofs are now refused.")
    elif args[:2] == ["passkeys", "list"]:
        parsed = parse_args("ui", args[2:], flags={"--json"})
        principal = _owner(paths)
        keys = (Operator() if remote else PasskeyStore(paths)).listing(principal)
        print(json.dumps(keys, indent=2) if parsed.has("--json") else
              "\n".join(f"{key['credential_id']}  {key['label']}" for key in keys) or "No passkeys. Run ui enroll.")
    elif args[:2] == ["passkeys", "remove"]:
        parsed = parse_args("ui", args[2:], max_positional=1)
        if len(parsed.positional) != 1:
            usage_error("ui", "passkeys remove needs one credential id from ui passkeys list")
        principal = _owner(paths)
        (Operator() if remote else PasskeyStore(paths)).remove(principal, parsed.positional[0])
        print("Passkey removed. Its browser sessions and unused approvals are now refused.")
    elif args[:2] == ["passkeys", "approver"]:
        parsed = parse_args("ui", args[2:], max_positional=1)
        if len(parsed.positional) != 1:
            usage_error("ui", "passkeys approver needs one credential id from ui passkeys list")
        if os.geteuid() != 0:
            raise PermissionError("Choosing a passkey that may approve access needs the supervisor account: "
                                  "sudo boxmunge-server ui passkeys approver ID")
        from boxmunge.api import access_approvers
        access_approvers.allow(paths, parsed.positional[0])
        print("This passkey may now approve requests for access, on the /approvals page of the sign-in host.")
    elif args[0] in {"enroll", "enrollment"}:
        principal, config = _owner(paths), ui_config.read(paths)
        service = Operator() if remote else Ceremonies(paths, config["auth_host"], build_registry(),
                             authorize_resource=PluginGrants(paths).authorize)
        if args[0] == "enroll":
            parsed = parse_args("ui", args[1:], options={"--label"}, flags={"--wait"})
            result = service.enrollment(principal, parsed.get("--label") or "passkey")
            # Flushed: over SSH without a terminal, output is held back until the command
            # ends, and --wait waits for someone to open this link.
            print(f"Open https://{config['auth_host']}/enroll/{result['id']}#token={result['token']}")
            print("This link expires in ten minutes and works once. Keep it private.", flush=True)
            if parsed.has("--wait"):
                deadline = time.monotonic() + 120
                while time.monotonic() < deadline:
                    pending = service.pending(result["id"], "enroll")
                    if pending["status"] == "approved":
                        print("Passkey enrolled.")
                        return
                    time.sleep(1)
                raise StateError(f"Still waiting. Check ui enrollment {result['id']} after completing the browser step.")
        else:
            parsed = parse_args("ui", args[1:], max_positional=1)
            if len(parsed.positional) != 1:
                usage_error("ui", "enrollment needs the id printed by ui enroll")
            record = service.pending(parsed.positional[0], "enroll")
            print("Passkey enrolled." if record["status"] == "approved" else
                  "Passkey not enrolled yet. Complete the browser step or run ui enroll again.")
    else:
        usage_error("ui", "Choose enable, setup, enroll, enrollment, passkeys list/remove/approver, sessions list/revoke, theme install/list/remove, or auth-host set.")
