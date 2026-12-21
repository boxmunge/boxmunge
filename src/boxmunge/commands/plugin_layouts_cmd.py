# SPDX-License-Identifier: Apache-2.0
"""Fetch edited layouts over SSH without mixing status text into stdout."""
import hashlib
import os
import subprocess
import sys

from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.commands.argv import parse_args
from boxmunge.docker_run import DockerError
from boxmunge.paths import BoxPaths, validate_project_name
from boxmunge.plugin_layouts import fetch, normalized_tar, validate_id
from boxmunge.plugin_store import installed
from boxmunge.state import StateError


def cmd_plugin_layouts(args):
    parsed = parse_args('plugin-layouts', args, min_positional=1, max_positional=1, options={'--id'})
    try:
        name, identifier = parsed.positional[0], parsed.get('--id')
        validate_project_name(name)
        if identifier is not None:
            validate_id(identifier)
        paths = BoxPaths()
        entry = installed(paths).get(name)
        if entry is None:
            raise ValueError(f'Unknown plugin {name}. Check plugin list over SSH.')
        release = entry.release or {}
        if os.geteuid() != 0 and release.get('kind') != 'source':
            raise ValueError(f'Registry plugin {name}: fetch its layouts as root with sudo boxmunge-server plugin-layouts {name}.')
        if release.get('kind') != 'source' and not isinstance(release.get('publisher'), dict):
            raise ValueError(f'Plugin {name} has no registered data storage identity. Inspect plugin list over SSH.')
        files, skipped = fetch(name, release, identifier)
        output = files[identifier] if identifier is not None else normalized_tar(files)
        AuditLog(paths.audit_log, create=False).append(audit_record(
            'operator:supervisor' if os.geteuid() == 0 else 'operator:deploy',
            'plugin.layouts_fetch', 'succeeded',
            params={'plugin': name, **({'id': identifier} if identifier is not None else {}),
                    'files': len(files), 'bytes': sum(map(len, files.values()))}))
        for key, content in sorted(files.items()):
            print(f'{key}  {len(content) / 1024:.1f} KiB  sha256:{hashlib.sha256(content).hexdigest()}', file=sys.stderr)
        for leftover in skipped:
            print(f'Skipped {leftover}: an unfinished save left it behind; it is not a layout.', file=sys.stderr)
        if not files:
            print(f'Plugin {name} has no edited layouts (nothing saved in the editor).', file=sys.stderr)
        print(f'{len(files)} layouts, {sum(map(len, files.values()))} bytes.', file=sys.stderr)
        sys.stdout.buffer.write(output)
    except (ValueError, OSError, StateError, DockerError, AuditError, subprocess.SubprocessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
