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
        usage_error("plugin", "Choose install, list, access, remove or heal.")
    sub = args[0]
    if sub == "list":
        parsed = parse_args("plugin", args[1:], flags={"--json"})
        records = PluginStore(paths).entries()
        from boxmunge.plugin_access import BoxConsent
        from boxmunge.plugin_root_flags import RootFlags
        box = BoxConsent.load(paths) if records else BoxConsent.of()
        flags = RootFlags.load(paths)
        if parsed.has('--json'):
            print(json.dumps({name: {**entry,
                'root_wildcard': box.entries['*'][name].tier if name in box.entries.get('*', {}) else None,
                'security_flag': name in flags.security} for name, entry in records.items()}, indent=2))
        else:
            for name, entry in records.items():
                wildcard = box.entries.get('*', {}).get(name)
                print(f"{name}  {entry['phase']}  {entry['host']}  "
                      f"root *: {wildcard.tier if wildcard else 'none'}  "
                      f"security: {'on' if name in flags.security else 'off'}")
            if not records:
                print('No plugins installed.')
        return
    if sub == "access":
        from boxmunge.commands.plugin_access_cmd import run as access
        access(args[1:], paths)
        return
    if sub == 'wall':
        if os.geteuid() != 0:
            raise PermissionError('Status screen support needs root. Run sudo boxmunge-server plugin wall.')
        parsed = parse_args('plugin', args[1:], min_positional=2, max_positional=2)
        name, state = parsed.positional
        if state not in ('on', 'off'):
            usage_error('plugin', 'Choose on or off for status screen support.')
        from boxmunge.api import plugin_wall
        plugin_wall.set_support(paths, name, state == 'on')
        print(f'Status screens for {name}: {state}.')
        return
    if sub == "grants":
        usage_error("plugin", "plugin grants was removed; use plugin access show or plugin access add.")
    if sub not in {"install", "remove", "heal"}:
        usage_error("plugin", "Choose install, list, access, remove or heal.")
    if os.geteuid() != 0:
        raise PermissionError("Plugin changes need the supervisor account. Run sudo boxmunge-server plugin " + sub)
    if sub == "install":
        require_stable_platform(paths)
    # Same root-only lock as the upgrade shim: no unit/network change can
    # race a slot swap or a user-namespace migration.
    from boxmunge.plugin_runner_lock import runner_lock
    admission = nullcontext()
    if sub == 'remove':
        parsed_remove = parse_args('plugin', args[1:], min_positional=1, max_positional=1, flags={'--purge', '--yes'})
        from boxmunge.paths import validate_project_name
        validate_project_name(parsed_remove.positional[0])
        admission = runner_lock(paths, timeout=120, plugin=parsed_remove.positional[0])
    with admission, root_lock(paths, paths.upgrade_lock):
        if sub == "install":
            parsed = parse_args("plugin", args[1:], max_positional=1,
                options={"--source", "--ref", "--path", "--version", "--host", "--auth-host", "--publisher-issuer", "--publisher-subject", "--publisher-repository", "--data-limit-mib"},
                flags={"--yes"})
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
                # Set up once every check has passed and the source is confirmed,
                # so a refusal leaves no UI config or keys behind.
                def setup():
                    ui_config.setup(paths, auth_host)
            manager = PluginManager(paths, DockerPluginBackend(paths, auth_host=auth_host) if auth_host
                                    else DockerPluginBackend(paths))
            from boxmunge.commands.confirm import confirm
            record = manager.install(source, version, identity, host=parsed.get("--host"),
                                     confirm_operate=parsed.has("--yes"), confirm=confirm, before_changes=setup,
                                     data_limit_bytes=int(parsed.get("--data-limit-mib")) * 1024**2 if parsed.get("--data-limit-mib") is not None else None)
            print(f"Plugin {record['name']} installed at https://{record['host']}. Sign in with your passkey.")
        elif sub == "remove":
            parsed = parse_args("plugin", args[1:], min_positional=1, max_positional=1, flags={"--purge", "--yes"})
            manager = PluginManager(paths, _existing_backend(paths))
            purged = manager.remove(parsed.positional[0], purge=parsed.has("--purge"))
            print("Plugin removed. Its access entries, route, socket and running container are gone. Project files and backups remain for inspection.")
            from boxmunge.plugin_ownership import runtime
            kept = runtime(paths, parsed.positional[0])
            if parsed.has("--purge"):
                print(f"The runtime folder {kept} and the retired project files in it were deleted; the name is free.")
            elif kept.is_dir():
                print(f"Kept for inspection in {kept}: {', '.join(sorted(p.name for p in kept.iterdir()))} "
                      f"(the retired project files are retired-project-*; remove with --purge to delete them and free the name).")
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
            usage_error("plugin", "Choose install, list, access, remove or heal.")


def _existing_backend(paths):
    """Remove works on an unremapped box; install and heal do not."""
    backend = DockerPluginBackend(paths, existing_only=True)
    if backend.offset == 0:
        from boxmunge.userns.requirement import UNREMAPPED_CLEANUP
        print(UNREMAPPED_CLEANUP)
    return backend
