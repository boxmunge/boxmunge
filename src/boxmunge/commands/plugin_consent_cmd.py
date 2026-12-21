# SPDX-License-Identifier: Apache-2.0
"""Root's narrow project-consent publication entry point."""
import os
import sys

from boxmunge import plugin_policy
from boxmunge.commands.argv import usage_error
from boxmunge.paths import BoxPaths
from boxmunge.plugin_consent_snapshot import publish, remove


def cmd_plugin_consent(args):
    if len(args) != 2 or any(arg.startswith("-") for arg in args):
        usage_error("plugin-consent", "Use exactly publish|remove <project>; options are refused.")
    operation, project = args
    if operation not in {"publish", "remove"}:
        usage_error("plugin-consent", "Choose publish or remove.")
    paths = BoxPaths()
    try:
        if os.geteuid() != plugin_policy.OWNER:
            raise PermissionError(f"Plugin consent snapshots require root. Run sudo "
                                  f"{paths.bin / 'boxmunge-consent-snapshot'} {operation} {project}.")
        {"publish": publish, "remove": remove}[operation](paths, project)
    except (PermissionError, ValueError) as exc:
        # A refusal is one plain line, never a traceback.
        print(f"boxmunge plugin-consent: {operation} {project} refused: {exc}", file=sys.stderr)
        sys.exit(1)
