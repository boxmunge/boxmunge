# SPDX-License-Identifier: Apache-2.0
"""Ask root to publish a project's consent, enrol a new project or end a deleted one's access."""
import os
import subprocess
import sys

from boxmunge.paths import validate_project_name, validate_storage_project_name


def enrol(paths, project):
    """Enrol a project that was just registered; publishing its consent does it."""
    return update(paths, 'publish', project, failed=(
        f"Project '{project}' is registered but not enrolled, so no plugin or project key can be given access to it"))


def end(paths, project):
    """End a deleted project's access."""
    return update(paths, 'remove', project)


def update(paths, operation, project, *, failed=None):
    """Whether root did it; if not, says so with the command that does. The caller
    has finished switching, registering or deleting, under any project lock it holds."""
    if operation not in {'publish', 'remove'}:
        raise ValueError('Choose publish or remove.')
    argv = [str(paths.bin / 'boxmunge-consent-snapshot'), operation, project]
    if os.geteuid() != 0:
        argv = ['sudo', '-n', *argv]
    try:
        (validate_project_name if operation == 'publish' else validate_storage_project_name)(project)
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
    failed = failed or ('deployed; plugin consent not updated' if operation == 'publish' else
                        f"access to '{project}' has not ended: its plugin grants and project keys are still in force")
    print(f'{failed}; run `sudo {paths.bin / "boxmunge-consent-snapshot"} {operation} {project}`',
          file=sys.stderr)
    return False
