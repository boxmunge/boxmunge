# SPDX-License-Identifier: Apache-2.0
"""Operator plugin commands. No web route reaches this lifecycle."""
import json
import os
import sys
from contextlib import nullcontext

from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.lock_file import root_lock
from boxmunge.paths import BoxPaths
from boxmunge.plugin_backend import DockerPluginBackend
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_store import PluginStore, require_stable_platform
from boxmunge.plugin_grant_map import describe
from boxmunge.state import StateError
from boxmunge.userns.offset import RemapError
from boxmunge.supply_chain.verify import Identity, VerifyError


def cmd_plugin(args):
    # As install.sh and the upgrade shim: what Docker, systemd and useradd
    # make for us is not trimmed by a strict (CIS 077) operator umask. Our own
    # modes are set exactly anyway (plugin_host.exact_mode).
    os.umask(0o022)
    try:
        run(args, BoxPaths())
    except (ValueError, OSError, StateError, VerifyError, RemapError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def run(args, paths):
    if not args:
        usage_error("plugin", "Choose install, list, grants, remove or heal.")
    sub = args[0]
    if sub == "list":
        parsed = parse_args("plugin", args[1:], flags={"--json"})
        records = PluginStore(paths).entries()
        print(json.dumps(records, indent=2) if parsed.has("--json") else
              "\n".join(f"{name}  {entry['phase']}  {describe(entry)}  {entry['host']}{'  security_view' if entry.get('security_view') else ''}" for name, entry in records.items())
              or "No plugins installed.")
        return
    if sub not in {"install", "grants", "remove", "heal"}:
        usage_error("plugin", "Choose install, list, grants, remove or heal.")
    if os.geteuid() != 0:
        raise PermissionError("Plugin changes need the supervisor account. Run sudo boxmunge-server plugin " + sub)
    if sub == "install":
        require_stable_platform(paths)
    # Same root-only lock as the upgrade shim: no unit/network change can
    # race a slot swap or a user-namespace migration.
    from boxmunge.plugin_runner_lock import runner_lock
    admission = nullcontext()
    if sub == 'remove':
        parsed_remove = parse_args('plugin', args[1:], min_positional=1, max_positional=1, flags={'--purge'})
        from boxmunge.paths import validate_project_name
        validate_project_name(parsed_remove.positional[0])
        admission = runner_lock(paths, timeout=120, plugin=parsed_remove.positional[0])
    with admission, root_lock(paths, paths.upgrade_lock):
        if sub == "install":
            parsed = parse_args("plugin", args[1:], max_positional=1,
                options={"--source", "--ref", "--path", "--version", "--host", "--auth-host", "--publisher-issuer", "--publisher-subject", "--publisher-repository", "--data-limit-mib", "--operate", "--observe"},
                flags={"--confirm-all-projects", "--accept-requested-grant", "--yes", "--security-view"})
            version, identity = parsed.get("--version"), None
            if parsed.get("--source") is not None:
                registry_flags = {"--version", "--publisher-issuer", "--publisher-subject", "--publisher-repository"}
                if parsed.positional or any(parsed.get(flag) is not None for flag in registry_flags):
                    usage_error("plugin", "--source conflicts with registry arguments (--version, --publisher-* and REPOSITORY).")
                from boxmunge.plugin_source import source_spec
                source = source_spec(parsed.get("--source"), parsed.get("--ref"), parsed.get("--path"))
            else:
                if parsed.get("--ref") is not None or parsed.get("--path") is not None:
                    usage_error("plugin", "--ref and --path require --source.")
                issuer, subject = parsed.get("--publisher-issuer"), parsed.get("--publisher-subject")
                if not parsed.positional or not version or not issuer or not subject:
                    usage_error("plugin", "Install needs --version, --publisher-issuer and --publisher-subject. These explicitly pin the publisher you reviewed.")
                source = parsed.positional[0]
                identity = Identity(issuer, subject, source, parsed.get("--publisher-repository"))
                from boxmunge.plugin_publisher import for_version
                for_version(identity, version)
            auth_host, setup = parsed.get("--auth-host"), None
            if auth_host:
                from boxmunge import ui_config
                if os.path.lexists(paths.config / "ui.json"):
                    raise ValueError("The auth host is already configured. Omit --auth-host; use ui auth-host set over SSH to change it.")
                ui_config.validate_host(auth_host)
                # Set up once every check has passed and the grant is confirmed,
                # so a refusal leaves no UI config or keys behind.
                def setup():
                    ui_config.setup(paths, auth_host)
            manager = PluginManager(paths, DockerPluginBackend(paths, auth_host=auth_host) if auth_host
                                    else DockerPluginBackend(paths))
            from boxmunge.commands.confirm import confirm
            record = manager.install(source, version, identity, host=parsed.get("--host"),
                                     confirm_all=parsed.has("--confirm-all-projects"),
                                     accept_requested_grant=parsed.has("--accept-requested-grant"),
                                     confirm_operate=parsed.has("--yes"), confirm=confirm, before_changes=setup,
                                     security_view=True if parsed.has("--security-view") else None,
                                     operate=scope(parsed.get("--operate")), observe=scope(parsed.get("--observe")),
                                     data_limit_bytes=int(parsed.get("--data-limit-mib")) * 1024**2 if parsed.get("--data-limit-mib") is not None else None)
            print(f"Plugin {record['name']} installed at https://{record['host']}. Sign in with your passkey.")
        elif sub == "grants":
            parsed = parse_args("plugin", args[1:], min_positional=1, max_positional=1,
                                options={"--operate", "--observe"}, flags={"--confirm-all-projects", "--security-view", "--no-security-view"})
            if parsed.has("--security-view") and parsed.has("--no-security-view"):
                usage_error("plugin", "Choose --security-view or --no-security-view, not both.")
            manager = PluginManager(paths, _existing_backend(paths))
            manager.grants(parsed.positional[0], operate=scope(parsed.get("--operate")), observe=scope(parsed.get("--observe")),
                           confirm_all=parsed.has("--confirm-all-projects"),
                           security_view=True if parsed.has("--security-view") else False if parsed.has("--no-security-view") else None)
            print("Plugin grant updated. Queued jobs and sessions still obey the current project scope.")
        elif sub == "remove":
            parsed = parse_args("plugin", args[1:], min_positional=1, max_positional=1, flags={"--purge"})
            manager = PluginManager(paths, _existing_backend(paths))
            purged = manager.remove(parsed.positional[0], purge=parsed.has("--purge"))
            print("Plugin removed. Its grant, route, socket and running container are gone. Project files and backups remain for inspection.")
            from boxmunge.plugin_storage import name as volume_name
            volume = volume_name(parsed.positional[0])
            if purged:
                print(f"The /data volume {volume} was purged.")
            elif parsed.has("--purge"):
                print("No /data volume was registered for this plugin; no data volume was purged.")
            else:
                print(f"Any retained /data volume {volume} remains. To delete it after inspection or backup, "
                      f"run docker volume rm {volume} over SSH.")
        elif sub == "heal":
            parse_args("plugin", args[1:])
            manager = PluginManager(paths, DockerPluginBackend(paths))
            problems = manager.heal()
            if problems:
                raise ValueError("Some plugins need attention; see the messages above. Fix them and retry plugin heal.")
            print("Plugin units, mapped identities and private ingress are restored.")
        else:
            usage_error("plugin", "Choose install, list, grants, remove or heal.")


def _existing_backend(paths):
    """grants and remove work on an unremapped box; install and heal do not."""
    backend = DockerPluginBackend(paths, existing_only=True)
    if backend.offset == 0:
        from boxmunge.userns.requirement import UNREMAPPED_CLEANUP
        print(UNREMAPPED_CLEANUP)
    return backend


def scope(value):
    return None if value is None else "all" if value == "all" else value.split(",")
