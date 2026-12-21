# SPDX-License-Identifier: Apache-2.0
"""Publish after a completed switch without changing the operation's result."""
import os
import subprocess
import sys

from boxmunge.paths import validate_project_name


def update(paths, operation, project):
    """The caller holds the project lock and has finished switching or deleting."""
    if operation not in {'publish', 'remove'}:
        raise ValueError('Choose publish or remove.')
    argv = [str(paths.bin / 'boxmunge-consent-snapshot'), operation, project]
    if os.geteuid() != 0:
        argv = ['sudo', '-n', *argv]
    try:
        validate_project_name(project)
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=30, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        if result.returncode == 0:
            return True
        reason = getattr(result, 'stderr', b'')
        if isinstance(reason, bytes):
            reason = reason.decode('utf-8', errors='replace')
        if reason:
            print('\n'.join(reason.splitlines()[-10:]), file=sys.stderr)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
    state = 'deployed' if operation == 'publish' else 'deleted'
    print(f'{state}; plugin consent not updated; run `sudo {paths.bin / "boxmunge-consent-snapshot"} {operation} {project}`',
          file=sys.stderr)
    return False
