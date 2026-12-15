# SPDX-License-Identifier: Apache-2.0
"""Set up the admin binding before a production release can render or switch."""
import os
import subprocess

from boxmunge.paths import validate_project_name
from boxmunge.safe_text import line
from boxmunge.release_target import DeployRefused


def _pass_through(result):
    """The helper's informational lines belong in the deploy's output."""
    out = getattr(result, 'stdout', b'')
    if isinstance(out, bytes):
        out = out.decode('utf-8', errors='replace')
    for text in (out or '').splitlines()[-10:]:
        print(f'  {line(text)}')


def ensure(paths, project, ids):
    validate_project_name(project)
    if (ids is None or type(ids[0]) is not int or not 1 <= ids[0] < 65536
            or type(ids[1]) is not int or not 0 <= ids[1] < 65536):
        raise DeployRefused(['App admin key setup failed: the admin service needs a numeric non-root user '
                             '(UID 1..65535, GID 0..65535). Nothing was changed. Set a numeric user for '
                             'the service in compose.yml or the manifest, then redeploy.'])
    argv = [str(paths.bin / 'boxmunge-app-keys'), 'ensure', project]
    if os.geteuid() != 0:
        argv = ['sudo', '-n', *argv]
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                                check=False, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        if result.returncode == 0:
            _pass_through(result)
            return
        stderr = getattr(result, 'stderr', b'')
        if isinstance(stderr, bytes):
            stderr = stderr.decode('utf-8', errors='replace')
        reason = line(' '.join(stderr.splitlines()[-10:])) or f'helper exited with status {result.returncode}'
        if result.returncode == 75:
            # The repair command would wait on the same lock, so it is not offered.
            raise DeployRefused(['App admin key setup failed: an upgrade is running; '
                                 'retry the deploy. Nothing was changed.'])
        if result.returncode == 127 or ('boxmunge-app-keys' in reason and
                                        any(word in reason for word in ('not found', 'No such file'))):
            reason = 'the helper is missing; re-run the upgrade (install.sh may not have finished)'
    except FileNotFoundError:
        reason = 'the helper is missing; re-run the upgrade (install.sh may not have finished)'
    except (OSError, subprocess.TimeoutExpired) as exc:
        reason = str(exc)
    raise DeployRefused([f'App admin key setup failed: {reason.rstrip(".")}. '
                         f'Run sudo boxmunge-server ui app-keys provision {project} '
                         f'--uid {ids[0]} --gid {ids[1]}, then redeploy.'])
