# SPDX-License-Identifier: Apache-2.0
"""Internal root command, started by the plugin request path unit."""
import os
import sys
from pathlib import Path

from boxmunge.commands.argv import parse_args
from boxmunge.paths import BoxPaths


def cmd_plugin_runner(args):
    from boxmunge.plugin_redeploy import run_runner
    parsed = parse_args('_plugin-runner', args, flags={'--initialize'})
    if os.geteuid() != 0:
        raise PermissionError('_plugin-runner must run as root.')
    os.umask(0o022)
    if parsed.has('--initialize'):
        from boxmunge.plugin_spool import Spool
        from boxmunge.plugin_spool_setup import prepare_spool
        spool = Spool(BoxPaths(root=Path(os.environ.get("BOXMUNGE_ROOT", "/opt/boxmunge"))))
        prepare_spool(spool)
        spool.initialize()
        return
    sys.exit(run_runner(BoxPaths()))
